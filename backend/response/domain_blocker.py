"""Domain blocklist enforcement: DNS sinkhole (primary) + dynamic IP block.

Mechanism A - DNS sinkhole: a tiny stdlib UDP DNS server bound to the hotspot
gateway address (config ``domain_block.dns_listen``, default = the first local
address inside ``capture.monitored_subnet``) on port 53. A query whose name
matches the blocklist for the asking client (scope ``all`` or that IP,
subdomains included) is answered with A=0.0.0.0 (and an empty AAAA answer);
every other query is forwarded to ``domain_block.upstream``. The server runs
in a daemon thread, handles errors per packet, and never crashes the app.

If binding fails (port 53 already taken by Windows ICS / Mobile Hotspot, or
systemd-resolved) the status becomes ``degraded`` with the exact reason and
mechanism B takes over.

Mechanism B - dynamic IP block (fallback): when capture records a blocked
domain for a client, resolve it and ask the response adapter to drop the
resolved destination IPs for that client for ``response.isolation_ttl_min``
using tagged rules (Linux ``--comment sentinelnet-domain``, Windows rule name
``SentinelNet-dom-<ip>``). This is best effort: CDN IPs are shared.

dry_run: never touch the firewall and never change system DNS settings. The
sinkhole itself is a harmless userspace server and still answers blocked
names when ``domain_block.enabled`` is true; every action is logged dry-run.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import struct
import threading
import time

from ..db import Database
from ..settings import Settings
from .base import ResponseAdapter, run_cmd

log = logging.getLogger("sentinelnet.domain_block")

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
DNS_PORT = 53
_QTYPE_A = 1
_QTYPE_AAAA = 28


def _local_ipv4_addresses() -> set[str]:
    """Best-effort local IPv4 enumeration (iproute2 / netsh / ipconfig)."""
    addrs: set[str] = set()
    for cmd in (["ip", "-4", "-o", "addr", "show"],
                ["netsh", "interface", "ipv4", "show", "addresses"],
                ["ipconfig"]):
        ok, out = run_cmd(cmd)
        if not ok:
            continue
        for m in _IPV4_RE.finditer(out):
            try:
                addrs.add(str(ipaddress.ip_address(m.group(1))))
            except ValueError:
                continue
        if addrs:
            break
    return addrs


def parse_qname(data: bytes) -> tuple[str, int, int]:
    """(qname, offset after the question, qtype) of one DNS query packet."""
    if len(data) < 12:
        raise ValueError("short DNS packet")
    labels: list[str] = []
    i = 12
    while i < len(data):
        ln = data[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:            # compression pointer (not valid here)
            i += 2
            break
        if i + 1 + ln > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[i + 1:i + 1 + ln].decode("ascii", "replace"))
        i += 1 + ln
    if i + 4 > len(data):
        raise ValueError("truncated DNS question")
    qtype = struct.unpack("!H", data[i:i + 2])[0]
    return ".".join(labels), i + 4, qtype


def build_blocked_response(query: bytes, question_end: int, qtype: int) -> bytes:
    """NOERROR response: A=0.0.0.0 for an A query, empty for AAAA/others."""
    tid = query[:2]
    flags = struct.pack("!H", 0x8180)                  # QR=1, RD=1, RA=1
    answer_count = 1 if qtype == _QTYPE_A else 0
    header = tid + flags + struct.pack("!HHHH", 1, answer_count, 0, 0)
    question = query[12:question_end]
    resp = header + question
    if qtype == _QTYPE_A:
        # name pointer 0xC00C, type A, class IN, ttl 60, rdlength 4, 0.0.0.0
        resp += struct.pack("!HHI", 0xC00C, _QTYPE_A, 1)
        resp += struct.pack("!H", 60) + struct.pack("!H", 4) + socket.inet_aton("0.0.0.0")
    return resp


class DomainBlocker:
    """Enforces the analyst blocklist (see module docstring)."""

    def __init__(self, settings: Settings, db: Database,
                 adapter: ResponseAdapter):
        self.settings = settings
        self.db = db
        self.adapter = adapter
        self.cfg = settings.domain_block
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._listen_addr: str | None = None
        self._port = DNS_PORT
        self._upstream_port = DNS_PORT
        self._status = "ok"
        self._reason = "disabled (domain_block.enabled: false)"
        self._doh_applied = False
        # (src_ip, dst_ip) -> expiry timestamp for mechanism B
        self._dst_until: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self.blocked_answers = 0
        self.forwarded = 0
        self.dst_blocks = 0

    # ------------------------------------------------------------- lifecycle
    def start(self, port: int = DNS_PORT, upstream_port: int = DNS_PORT) -> None:
        """Start the sinkhole. Never raises: binding problems degrade to B."""
        if not self.cfg.enabled:
            self._status = "ok"
            self._reason = "disabled (domain_block.enabled: false)"
            return
        self._port = port
        self._upstream_port = upstream_port
        addr = self.cfg.dns_listen
        if addr == "auto":
            addr = self._auto_listen_addr()
        if not addr:
            self._status = "degraded"
            self._reason = ("no local address inside "
                            f"{self.settings.capture.monitored_subnet} to bind the "
                            "DNS sinkhole - fallback: dynamic IP block only")
            log.warning("domain_block: %s", self._reason)
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((addr, port))
            sock.settimeout(1.0)
        except OSError as e:
            try:
                sock.close()
            except OSError:
                pass
            self._status = "degraded"
            self._reason = (f"cannot bind DNS sinkhole on {addr}:{port} "
                            f"({e}) - fallback: dynamic IP block (mechanism B)")
            log.warning("domain_block: %s", self._reason)
            return
        self._sock = sock
        self._listen_addr = addr
        self._thread = threading.Thread(target=self._serve, name="domain-block-dns",
                                        daemon=True)
        self._thread.start()
        self._status = "ok"
        self._reason = (f"DNS sinkhole on {addr}:{port} (upstream "
                        f"{self.cfg.upstream})")
        if self.adapter.dry_run:
            log.info("domain_block dry-run: sinkhole active, no firewall/DNS changes")
        log.info("domain_block: %s", self._reason)
        self._maybe_block_doh()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        # remove the destination-IP rules this component created (tagged only)
        with self._lock:
            pairs = list(self._dst_until)
            self._dst_until.clear()
        for src, dst in pairs:
            try:
                self.adapter.unblock_dst(src, dst)
            except Exception:
                log.exception("domain_block: unblock_dst failed on stop")
        if self._doh_applied:
            try:
                self.adapter.unblock_doh(self.settings.capture.monitored_subnet)
            except Exception:
                log.exception("domain_block: unblock_doh failed on stop")
            self._doh_applied = False

    # ---------------------------------------------------------------- status
    def status(self) -> dict:
        if not self.cfg.enabled:
            return {"status": "ok",
                    "reason": "disabled (domain_block.enabled: false)",
                    "mechanism": "none"}
        listening = self._sock is not None
        return {
            "status": self._status,
            "reason": self._reason,
            "mechanism": "dns-sinkhole" if listening else "dynamic-ip-block",
            "listen": f"{self._listen_addr}:{self._port}" if listening else None,
            "upstream": self.cfg.upstream,
            "dry_run": self.adapter.dry_run,
            "block_dot_doh": self.cfg.block_dot_doh and not self.adapter.dry_run,
            "blocked_answers": self.blocked_answers,
            "forwarded": self.forwarded,
            "dst_blocks": self.dst_blocks,
        }

    # ------------------------------------------------------------- mechanism A
    def _auto_listen_addr(self) -> str | None:
        try:
            net = self.settings.monitored_network
        except ValueError:
            return None
        candidates: list[str] = []
        for a in sorted(_local_ipv4_addresses()):
            try:
                if ipaddress.ip_address(a) in net:
                    candidates.append(a)
            except ValueError:
                continue
        if not candidates:
            # the address used to reach the upstream may still be in-subnet
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect((self.cfg.upstream, self._upstream_port))
                    candidates.append(s.getsockname()[0])
            except OSError:
                pass
        return candidates[0] if candidates else None

    def _serve(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return                     # socket closed by stop()
            try:
                self._handle(data, addr)
            except Exception:
                log.exception("domain_block: error handling a DNS packet from %s",
                              addr[0] if addr else "?")

    def _handle(self, data: bytes, addr) -> None:
        try:
            qname, question_end, qtype = parse_qname(data)
        except ValueError:
            return                          # ignore malformed packets
        src_ip = addr[0] if addr else ""
        if qname and self.db.is_blocked(qname, src_ip):
            resp = build_blocked_response(data, question_end, qtype)
            self._sock.sendto(resp, addr)
            self.blocked_answers += 1
            label = "dry-run " if self.adapter.dry_run else ""
            log.info("domain_block %ssinkhole: %s blocked for %s (A=0.0.0.0)",
                     label, qname, src_ip)
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(3.0)
                up.sendto(data, (self.cfg.upstream, self._upstream_port))
                resp, _ = up.recvfrom(4096)
            self._sock.sendto(resp, addr)
            self.forwarded += 1
        except OSError as e:
            log.warning("domain_block: upstream %s failed for %s: %s",
                        self.cfg.upstream, qname or "?", e)

    # ------------------------------------------------------------- mechanism B
    def on_packet(self, pkt) -> None:
        """Capture hook: when a blocked domain is seen from a client and the
        sinkhole is not serving, block the resolved destination IPs."""
        if not self.cfg.enabled:
            return
        domain = getattr(pkt, "domain", "") or ""
        src = getattr(pkt, "src", "") or ""
        if not domain or not src:
            return
        if not self.settings.in_monitored_subnet(src):
            return
        if self._sock is not None:
            return                          # mechanism A already answers it
        if not self.db.is_blocked(domain, src):
            return
        self.block_domain_ips(domain, src)

    def block_domain_ips(self, domain: str, src_ip: str) -> list[str]:
        """Resolve `domain` and ask the adapter to block each IP for `src_ip`."""
        if self.adapter.dry_run:
            log.info("domain_block dry-run: would block resolved IPs of %s for %s",
                     domain, src_ip)
            return []
        try:
            infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        except OSError as e:
            log.warning("domain_block: cannot resolve %s: %s", domain, e)
            return []
        ttl_s = self.settings.response.isolation_ttl_min * 60
        now = time.time()
        blocked: list[str] = []
        for info in infos:
            dst = info[4][0]
            try:
                dst = str(ipaddress.ip_address(dst))
            except ValueError:
                continue
            if dst in {str(ipaddress.ip_address(x))
                       for x in self.settings.response.whitelist}:
                continue
            with self._lock:
                expiry = self._dst_until.get((src_ip, dst))
                if expiry is not None and expiry > now:
                    continue
            try:
                ok, msg = self.adapter.block_dst(src_ip, dst)
            except Exception as e:
                log.warning("domain_block: block_dst failed %s->%s: %s",
                            src_ip, dst, e)
                continue
            if ok:
                with self._lock:
                    self._dst_until[(src_ip, dst)] = now + ttl_s
                self.dst_blocks += 1
                blocked.append(dst)
                log.info("domain_block: %s for %s -> blocked dst %s (%s)",
                         domain, src_ip, dst, msg)
            else:
                log.warning("domain_block: adapter refused %s->%s: %s",
                            src_ip, dst, msg)
        return blocked

    def expire_dst_blocks(self, now: float | None = None) -> int:
        """Release destination-IP blocks whose isolation TTL expired."""
        now = now or time.time()
        with self._lock:
            expired = [k for k, until in self._dst_until.items() if until <= now]
            for k in expired:
                self._dst_until.pop(k, None)
        for src, dst in expired:
            try:
                self.adapter.unblock_dst(src, dst)
            except Exception:
                log.exception("domain_block: unblock_dst failed for %s->%s", src, dst)
        return len(expired)

    # -------------------------------------------------------- DoH/QUIC bypass
    def _maybe_block_doh(self) -> None:
        if not self.cfg.block_dot_doh or self.adapter.dry_run:
            return
        try:
            ok, msg = self.adapter.block_doh(self.settings.capture.monitored_subnet)
        except Exception as e:
            log.warning("domain_block: block_doh failed: %s", e)
            return
        self._doh_applied = ok
        log.info("domain_block: DoH/QUIC drop (TCP/853 + UDP/443): %s", msg)
