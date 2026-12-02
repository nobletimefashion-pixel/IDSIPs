"""Network-contact-domain and source-MAC tracking (telemetry, never scoring).

Domains come from three packet-level sources plus Suricata's DNS log:
  * dns.qname                     (tshark field, source="dns")
  * tls.handshake.extensions_server_name (SNI, source="sni")
  * http.host                     (source="http")
  * Suricata eve event_type=dns   (source="suricata")

These are network contacts only; they never establish a verified website
visit. Verified visits come solely from the paired browser extension
(/api/visited-sites). Everything here is written to the `domains` table
(retention-purged like the other tables) and read back by /api/domains.
Flow aggregation and model scoring are untouched: this is a side channel
that only adds context.

MACs are learned from eth.src / wlan.sa and stored on the hosts row the
first time an IP is seen, so the Users page can show "client IP + MAC"
for cross-OS client-capture topologies.
"""
from __future__ import annotations

import logging
import re
import threading
import time

from .db import Database
from .settings import Settings

log = logging.getLogger("sentinelnet.domains")

# A network-contact domain should look like one; drop empty/label-less junk
# (single labels like "localhost" are kept only for the .local case).
_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}$")

# Best-effort classification of a network-contact domain so background
# (OS/CDN/tracking) traffic can be told apart from user-facing sites.
_OS_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com",
    "office.com", "outlook.com", "skype.com", "azure.com", "bing.com",
    "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net",
    "google.com", "googleapis.com", "gstatic.com", "android.com",
    "googleusercontent.com", "ggpht.com", "youtube.com",
    "samsung.com", "samsungcloud.com", "xiaomi.com", "huawei.com",
    "amazon.com", "amazonaws.com", "cloudfront.net",
}
_CDN_DOMAINS = {
    "cloudflare.com", "cloudflare-dns.com", "cloudflarestream.com",
    "akamai.net", "akamaiedge.net", "akamaihd.net", "fastly.net",
    "fastlylb.net", "cdn.", "jsdelivr.net", "unpkg.com", "cdnjs.com",
}
_TRACKING_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.com", "facebook.net", "scorecardresearch.com",
    "quantserve.com", "hotjar.com", "segment.io", "mixpanel.com",
}


# Multi-label public suffixes: the registrable domain keeps one more label.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr",
    "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk", "com.tw",
    "co.in", "co.za", "co.il", "co.id", "com.my", "com.ph", "com.pk", "com.ng",
}
# Shared hosting where the sub-label IS the site (foo.github.io is a site, not
# a subdomain of github.io) - keep three labels.
_SHARED_HOSTING = {
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "herokuapp.com",
    "azurewebsites.net", "web.app", "firebaseapp.com", "pages.dev",
}


def registrable_domain(domain: str) -> str:
    """Best-effort eTLD+1 so 'se-010.whiskergalaxy.com' collapses to
    'whiskergalaxy.com', 'gemini.google.com' to 'google.com', and
    'a.b.example.co.uk' to 'example.co.uk'."""
    d = (domain or "").lower().rstrip(".")
    if not d:
        return d
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    last2 = ".".join(parts[-2:])
    if last2 in _SHARED_HOSTING and len(parts) >= 3:
        return ".".join(parts[-3:])
    if last2 in _MULTI_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def is_background(domain: str, source: str = "") -> bool:
    """True for OS / tracking / CDN noise that should be hidden by default.

    An explicit TLS SNI or HTTP Host means the client asked for that name, so
    it is a user-facing site even when the address belongs to a CDN. A DNS-only
    contact may just be a CDN edge or a background service, so it is treated as
    background.
    """
    if (source or "").lower() in ("sni", "http"):
        return False
    return classify_domain(domain) in ("os", "tracking", "cdn")


def evidence_rank(source: str) -> int:
    """Higher is stronger evidence that a site was actually requested:
    HTTP Host (2) > TLS SNI (1) > everything else (0)."""
    return {"http": 2, "sni": 1}.get((source or "").lower(), 0)


def classify_domain(domain: str) -> str:
    d = (domain or "").lower().rstrip(".")
    if not d:
        return "site"
    for cand in (d,):
        pass
    # suffix match against known sets
    for s in _OS_DOMAINS:
        if d == s or d.endswith("." + s):
            return "os"
    for s in _CDN_DOMAINS:
        if d == s or d.endswith("." + s) or ("." + s) in ("." + d):
            return "cdn"
    for s in _TRACKING_DOMAINS:
        if d == s or d.endswith("." + s):
            return "tracking"
    return "site"
_KEEP_SINGLE_LABEL = {"localhost"}


class DomainTracker:
    def __init__(self, settings: Settings, db: Database):
        self.settings = settings
        self.db = db
        self._lock = threading.Lock()
        # (src_ip, domain) -> last write ts; suppress duplicates per minute
        self._recent: dict[tuple[str, str], float] = {}
        self._mac_done: set[str] = set()
        self.domains_seen = 0
        self.macs_learned = 0

    # ----------------------------------------------------------------- input
    def on_packet(self, pkt) -> None:
        """Feed one parsed tshark packet. No-op when it carries no signal."""
        now = time.time()
        mac = getattr(pkt, "mac", "") or ""
        domain = getattr(pkt, "domain", "") or ""

        if mac:
            self._learn_mac(pkt.src, mac)

        if not domain:
            return
        if not _looks_like_domain(domain):
            return
        if not self._throttled(pkt.src, domain, now):
            return
        try:
            self.db.insert_domain(now, pkt.src, domain,
                                  getattr(pkt, "domain_src", "") or "packet",
                                  classify_domain(domain))
            self.domains_seen += 1
        except Exception:
            log.exception("domain insert failed")

    def on_suricata_dns(self, obj: dict) -> bool:
        """Handle one eve.json object; True when it was a DNS query event."""
        if obj.get("event_type") != "dns":
            return False
        dns = obj.get("dns") or {}
        q = dns.get("query")
        if not isinstance(q, str) or not q:
            # older Suricata: flat fields
            q = obj.get("dns_query") or ""
        src = obj.get("src_ip") or (obj.get("src") or {}).get("ip")
        if not q or not src:
            return True
        now = time.time()
        try:
            ts = obj.get("timestamp")
            if isinstance(ts, str):
                from datetime import datetime
                now = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
        q = q.lower().rstrip(".")
        if not _looks_like_domain(q):
            return True
        if not self._throttled(src, q, now):
            return True
        try:
            self.db.insert_domain(now, src, q, "suricata", classify_domain(q))
            self.domains_seen += 1
        except Exception:
            log.exception("domain insert failed (suricata)")
        return True

    def on_suricata_event(self, obj: dict) -> bool:
        """Dispatch any eve.json event that may carry a network-contact domain.

        Handles DNS queries, TLS SNI and HTTP Host so HTTPS endpoints seen by
        clients show up in the network-contact list (Suricata sees the SNI even
        when tshark misses the handshake). These are contacts, not verified visits.
        """
        et = obj.get("event_type")
        if et == "dns":
            return self.on_suricata_dns(obj)
        if et not in ("tls", "http"):
            return False

        if et == "tls":
            tls = obj.get("tls") or {}
            domain = tls.get("sni")
            source = "sni"
        else:
            http = obj.get("http") or {}
            domain = http.get("hostname") or http.get("host")
            source = "http"

        src = obj.get("src_ip") or (obj.get("src") or {}).get("ip")
        if not domain or not src:
            return True

        now = time.time()
        try:
            ts = obj.get("timestamp")
            if isinstance(ts, str):
                from datetime import datetime
                now = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass

        domain = str(domain).lower().rstrip(".")
        if not _looks_like_domain(domain):
            return True
        if not self._throttled(src, domain, now):
            return True
        try:
            self.db.insert_domain(now, src, domain, source, classify_domain(domain))
            self.domains_seen += 1
        except Exception:
            log.exception("domain insert failed (suricata %s)", et)
        return True

    # --------------------------------------------------------------- helpers
    def _learn_mac(self, ip: str, mac: str) -> None:
        mac = mac.lower()
        if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
            return
        if not self.settings.in_monitored_subnet(ip):
            return  # only track MACs of the clients we monitor
        with self._lock:
            if ip in self._mac_done:
                return
            if self.macs_learned >= 5000:
                return
            self.macs_learned += 1
            self._mac_done.add(ip)
        now = time.time()
        try:
            row = self.db.query_one("SELECT mac FROM hosts WHERE ip=?", (ip,))
            if row:
                self.db.update_host_mac(ip, mac)
            else:
                # minimal host row so every monitored client shows up with
                # its MAC even before any flow is scored
                self.db.upsert_host({
                    "ip": ip, "mac": mac, "last_seen": now, "status": "active",
                    "risk": 0.0, "flagged_flows": 0, "isolated_until": None,
                })
        except Exception:
            log.exception("mac update failed")

    def _throttled(self, src: str, domain: str, now: float) -> bool:
        """True when the (src, domain) pair was NOT written in the last 60s."""
        with self._lock:
            last = self._recent.get((src, domain))
            if last is not None and now - last < 60.0:
                return False
            self._recent[(src, domain)] = now
            if len(self._recent) > 20000:
                cutoff = now - 120.0
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}
            return True


def _looks_like_domain(d: str) -> bool:
    d = d.lower().strip().rstrip(".")
    if not d or len(d) > 253 or " " in d:
        return False
    if d in _KEEP_SINGLE_LABEL:
        return True
    return bool(_DOMAIN_RE.match(d))
