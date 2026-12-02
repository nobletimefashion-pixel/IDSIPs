"""FastAPI app: REST /api/* + WebSocket /ws/live + the static dashboard."""
from __future__ import annotations

import asyncio
import csv
import getpass
import io
import logging
import os
import socket
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .pipeline import Pipeline
from .settings import Settings, range_seconds
from .browser_activity import Pairing, normalize_event

log = logging.getLogger("sentinelnet.api")
if getattr(sys, "frozen", False):
    _meipass = getattr(sys, "_MEIPASS", None)
    STATIC_DIR = (Path(_meipass) if _meipass else Path(sys.executable).parent) / "static"
else:
    STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


# --------------------------------------------------------------------- WS hub
class Hub:
    """Fans pipeline events out to dashboard websockets (thread-safe)."""

    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()          # Starlette's accept() is async - must await it
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    def broadcast(self, msg: dict) -> None:
        if not self.clients or self.loop is None:
            return

        async def _send() -> None:
            dead: list[WebSocket] = []
            for ws in list(self.clients):
                try:
                    await ws.send_json(msg)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                self.clients.discard(ws)

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self.loop:
            self.loop.create_task(_send())
        else:
            asyncio.run_coroutine_threadsafe(_send(), self.loop)


# --------------------------------------------------------------------- models
class AnalystBody(BaseModel):
    analyst: str = Field(default="unknown", max_length=64)


class BlockBody(BaseModel):
    domain: str = Field(min_length=1, max_length=300)
    scope: str = Field(default="all", max_length=64)   # 'all' or a client IP
    reason: str = Field(default="", max_length=300)


class IsolateBody(BaseModel):
    reason: str = Field(default="", max_length=300)


def _local_identity() -> tuple[str, str, str | None]:
    """(account, hostname, best-effort LAN IP) of the host running the backend."""
    hostname = socket.gethostname()
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    domain = os.environ.get("USERDOMAIN") or os.environ.get("USERDNSDOMAIN")
    account = f"{domain}\\{user}" if os.name == "nt" and domain else user

    ip: str | None = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))  # TEST-NET-1 - no packet is actually sent
            ip = s.getsockname()[0]
        if ip and ip.startswith("127."):
            ip = None
    except OSError:
        ip = None
    return account, hostname, ip


def _is_extension_origin(origin: str) -> bool:
    return origin.startswith("chrome-extension://") or origin.startswith("moz-extension://")


# Small built-in OUI -> vendor map (best effort; full OS detection needs
# passive fingerprinting, which is not available here).
_OUI_VENDORS = {
    "00:1f:05": "Intel",
    "3c:22:fb": "Apple",
    "ac:de:48": "Apple",
    "f4:f5:d8": "Google",
    "7c:1e:52": "Microsoft",
    "9e:fc:e8": "Microsoft (virtual)",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:0c:29": "VMware",
    "00:1c:42": "Parallels",
}


def _vendor_from_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    oui = mac.strip().lower().replace("-", ":")[:8]
    return _OUI_VENDORS.get(oui)


# ---------------------------------------------------------------- app factory
def create_app(settings: Settings, mode: str = "demo",
               pcap_path: str | None = None) -> FastAPI:
    hub = Hub()
    pipeline = Pipeline(settings, mode, pcap_path, broadcast=hub.broadcast)
    browser_pairing = Pairing()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        hub.loop = asyncio.get_running_loop()
        pipeline.start()
        try:
            yield
        finally:
            pipeline.stop()

    app = FastAPI(title="SentinelNet", version="1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.pipeline = pipeline
    app.state.hub = hub
    app.state.browser_pairing = browser_pairing

    @app.middleware("http")
    async def browser_extension_cors(request: Request, call_next):
        origin = request.headers.get("origin", "")
        if request.url.path in ("/api/browser/pair", "/api/browser/event", "/api/browser/heartbeat") and _is_extension_origin(origin):
            if request.method == "OPTIONS":
                return Response(status_code=204, headers={"Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Methods": "POST, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Max-Age": "300", "Vary": "Origin"})
            response = await call_next(request)
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            return response
        return await call_next(request)

    db = pipeline.db

    # ------------------------------------------------------------- helpers
    def bounds(rng: str) -> tuple[float, float, float]:
        """(start, end, previous-period start) for ?range=1h|6h|24h|7d."""
        try:
            secs = range_seconds(rng)
        except ValueError as e:
            raise HTTPException(400, str(e))
        end = time.time()
        return end - secs, end, end - 2 * secs

    def require_token(request: Request) -> None:
        token = settings.server.api_token
        if not token:
            return  # bound to localhost with no token configured
        auth = request.headers.get("authorization", "")
        if auth != f"Bearer {token}":
            raise HTTPException(401, "missing or invalid api token")

    def parse_ts(value: str | None, default: float) -> float:
        if not value:
            return default
        try:
            return float(value)
        except ValueError:
            pass
        from datetime import datetime

        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            raise HTTPException(400, f"cannot parse timestamp: {value!r}")

    # ---------------------------------------------------------------- health
    @app.get("/api/health")
    def health() -> dict:
        return pipeline.health.snapshot()

    # --------------------------------------------------------------- summary
    @app.get("/api/domains")
    def domains(range: str = Query("24h"), limit: int = Query(25, ge=1, le=200),
                background: bool = Query(False)) -> dict:
        """Network contacts inferred from packet/DNS/TLS/HTTP metadata.

        This endpoint is not evidence of active website visits.
        """
        start, end, _ = bounds(range)
        rows = db.top_domains(start, end, limit=limit * 4)
        from .domains import registrable_domain as _reg
        agg: dict[str, dict] = {}
        for r in rows:
            reg = _reg(r["domain"])
            clients = [c for c in (r["clients"] or "").split(",") if c]
            if reg not in agg:
                agg[reg] = {
                    "domain": reg,
                    "source": r["source"] or "packet",
                    "category": r["category"] or "site",
                    "count": 0,
                    "clients": set(),
                    "last_seen": r["last_seen"],
                    "subdomains": set(),
                }
            a = agg[reg]
            a["count"] += r["count"]
            a["clients"].update(clients)
            a["subdomains"].add(r["domain"])
            if r["last_seen"] and (not a["last_seen"] or r["last_seen"] > a["last_seen"]):
                a["last_seen"] = r["last_seen"]
            if (r["category"] or "site") != "site" and a["category"] == "site":
                a["category"] = r["category"]
        items = []
        for reg, a in sorted(agg.items(), key=lambda kv: -kv[1]["count"]):
            items.append({
                "domain": a["domain"],
                "source": a["source"],
                "category": a["category"],
                "count": a["count"],
                "clients": sorted(a["clients"])[:8],
                "last_seen": a["last_seen"],
                "subdomains": len(a["subdomains"]),
            })
            if len(items) >= limit:
                break
        return {
            "items": items,
            "tracked": pipeline.domains.domains_seen,
            "evidence": "network_contact",
            "warning": "Network domains cannot establish a website visit. Use /api/visited-sites for browser-verified visits.",
        }

    @app.get("/api/visited-sites")
    def visited_sites(range: str = Query("24h"), limit: int = Query(100, ge=1, le=200)) -> dict:
        start, end, _ = bounds(range)
        # Require recent extension heartbeat as well as event timestamps so a
        # disconnected/restarted extension cannot leave a misleading active UI.
        items = db.verified_site_sessions(start, end, limit)
        connected = browser_pairing.is_paired()
        for item in items:
            item["status"] = "recently_active" if connected and end - item["last_seen"] <= 15 else "inactive"
        if not connected:
            items = []
        return {"items": items,
                "evidence": "browser_verified",
                "available": connected,
                "message": None if connected else "Browser extension disconnected; verified activity is unavailable."}

    @app.get("/api/browser/status")
    def browser_status() -> dict:
        return browser_pairing.status()

    @app.post("/api/browser/heartbeat")
    def browser_heartbeat(request: Request) -> dict:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not _is_extension_origin(request.headers.get("origin", "")):
            raise HTTPException(401, "extension is not paired")
        if not browser_pairing.authorize_heartbeat(auth[7:]):
            raise HTTPException(401, "extension pairing expired")
        return {"connected": True}

    @app.post("/api/browser/pair-code", dependencies=[Depends(require_token)])
    def browser_pair_code() -> dict:
        code, ttl = browser_pairing.create_code()
        return {"pairing_code": code, "expires_in_seconds": ttl}

    @app.post("/api/browser/pair")
    async def browser_pair(request: Request) -> dict:
        if not _is_extension_origin(request.headers.get("origin", "")):
            raise HTTPException(403, "extension origin required")
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "JSON body required")
        token = browser_pairing.pair(str(body.get("code", ""))) if isinstance(body, dict) else None
        if not token:
            raise HTTPException(403, "invalid or expired pairing code")
        return {"extension_token": token}

    @app.post("/api/browser/event")
    async def browser_event(request: Request) -> dict:
        if not _is_extension_origin(request.headers.get("origin", "")):
            raise HTTPException(403, "extension origin required")
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not browser_pairing.authorize(auth[7:]):
            raise HTTPException(401, "extension is not paired")
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "JSON body required")
        event = normalize_event(body)
        if not event:
            raise HTTPException(422, "invalid browser activity event")
        prev = db.query_one("SELECT ts,active,top_level_domain FROM browser_activity WHERE tab_ref=? ORDER BY ts DESC LIMIT 1", (event["tab_ref"],))
        if event["active"] and prev and prev["active"] and prev["top_level_domain"] == event["top_level_domain"]:
            event["active_seconds"] = max(0.0, min(event["ts"] - prev["ts"], 5.0))
        db.insert_browser_activity(event)
        browser_pairing.heartbeat()
        return {"accepted": True}

    @app.post("/api/browser/disconnect", dependencies=[Depends(require_token)])
    def browser_disconnect() -> dict:
        browser_pairing.disconnect()
        return {"status": "disconnected"}

    @app.get("/api/hosts/{ip}/domains")
    def host_domains(ip: str, range: str = Query("24h")) -> dict:
        import ipaddress as _ipa

        try:
            _ipa.ip_address(ip)
        except ValueError:
            raise HTTPException(400, f"invalid IP: {ip!r}")
        start, end, _ = bounds(range)
        rows = db.domains_for_host(start, end, ip)
        return {"items": rows}

    @app.get("/api/summary")
    def summary(range: str = Query("24h")) -> dict:
        start, end, prev = bounds(range)
        out = db.summary(start, end, prev)
        out["range"] = range
        return out

    @app.get("/api/anomaly-series")
    def anomaly_series(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        rows = db.anomaly_series(start, end, bucket=300)
        return {
            "buckets": [
                {"ts": r["b"], "max": round(r["max"] or 0, 4),
                 "avg": round(r["avg"] or 0, 4)}
                for r in rows
            ],
            "thresholds": {
                "alert": settings.thresholds.alert,
                "isolate": settings.thresholds.isolate,
            },
            "bucket_s": 300,
        }

    @app.get("/api/attack-types")
    def attack_types(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        rows = db.attack_types(start, end, settings.model.benign_label)
        return {"items": [{"label": r["label"], "count": r["count"]} for r in rows]}

    @app.get("/api/traffic")
    def traffic(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        bucket = 3600 if range in ("24h", "7d") else max(60, (end - start) // 60)
        rows = db.traffic(start, end, bucket=int(bucket))
        return {
            "unit": "Mbps",
            "bucket_s": int(bucket),
            "buckets": [
                {
                    "ts": r["b"],
                    "inbound": round((r["inbound_bps"] or 0) / 1e6, 3),
                    "outbound": round((r["outbound_bps"] or 0) / 1e6, 3),
                }
                for r in rows
            ],
        }

    @app.get("/api/top-sources")
    def top_sources(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        rows = db.top_sources(start, end)
        return {"items": [{"ip": r["ip"], "count": r["count"]} for r in rows]}

    @app.get("/api/top-talkers")
    def top_talkers(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        return {"items": db.top_talkers(start, end)}

    @app.get("/api/protocol-split")
    def protocol_split(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        return {"items": db.protocol_split(start, end)}

    @app.get("/api/alerts-by-hour")
    def alerts_by_hour(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        rows = db.alerts_by_hour(start, end)
        return {
            "buckets": [
                {"ts": r["b"], "ml": r["ml"], "suricata": r["suricata"]} for r in rows
            ]
        }

    # ------------------------------------------------------------- incidents
    @app.get("/api/incidents")
    def incidents(range: str = Query("24h"), limit: int = Query(50, ge=1, le=500)) -> dict:
        start, end, _ = bounds(range)
        return {"items": db.incidents(start, end, limit=limit)}

    # Body is REQUIRED (no None default): a cross-origin HTML form can only
    # send urlencoded/multipart bodies, which FastAPI rejects with 422 before
    # the handler runs - closing the empty-body CSRF hole on these actions.
    @app.post("/api/incidents/{incident_id}/approve", dependencies=[Depends(require_token)])
    def approve_incident(incident_id: int, body: AnalystBody) -> dict:
        analyst = body.analyst or "unknown"
        ok, detail = pipeline.policy.approve(incident_id, analyst)
        if not ok:
            raise HTTPException(409, detail)
        return {"ok": True, "detail": detail, "incident": db.incident_by_id(incident_id)}

    @app.post("/api/incidents/{incident_id}/deny", dependencies=[Depends(require_token)])
    def deny_incident(incident_id: int, body: AnalystBody) -> dict:
        analyst = body.analyst or "unknown"
        ok, detail = pipeline.policy.deny(incident_id, analyst)
        if not ok:
            raise HTTPException(409, detail)
        return {"ok": True, "detail": detail, "incident": db.incident_by_id(incident_id)}

    @app.post("/api/hosts/{ip}/release", dependencies=[Depends(require_token)])
    def release_host(ip: str, body: AnalystBody) -> dict:
        analyst = body.analyst or "unknown"
        import ipaddress

        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(400, f"invalid IP: {ip!r}")
        ok, detail = pipeline.policy.release_host(ip, actor=f"analyst:{analyst}")
        if not ok:
            raise HTTPException(409, detail)
        return {"ok": True, "detail": detail}

    # ------------------------------------------------- blocklist + isolation
    def _protected_ips() -> set[str]:
        """IPs that can never be isolated: response.whitelist plus the
        monitored subnet's gateway (e.g. the 192.168.137.1 Mobile Hotspot)."""
        import ipaddress

        protected = {str(ipaddress.ip_address(x)) for x in settings.response.whitelist}
        try:
            net = ipaddress.ip_network(settings.capture.monitored_subnet, strict=False)
            protected.add(str(net.network_address + 1))
        except ValueError:
            pass
        return protected

    @app.get("/api/blocklist")
    def get_blocklist() -> dict:
        return {"items": db.list_blocks()}

    @app.post("/api/blocklist", dependencies=[Depends(require_token)])
    def post_block(body: BlockBody) -> dict:
        try:
            entry = db.add_block(body.domain, scope=body.scope,
                                 added_by="analyst",
                                 reason=body.reason or None)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {"ok": True, "entry": entry}

    @app.delete("/api/blocklist", dependencies=[Depends(require_token)])
    async def delete_block(request: Request,
                           domain: str | None = Query(None),
                           scope: str | None = Query(None)) -> dict:
        if domain is None:
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(400, "provide 'domain' as a query param or in a JSON body")
            if not isinstance(body, dict):
                raise HTTPException(400, "body must be a JSON object")
            domain = body.get("domain")
            if scope is None:
                scope = body.get("scope")
        if not domain:
            raise HTTPException(400, "'domain' is required")
        try:
            removed = db.remove_block(str(domain), scope=str(scope) if scope else "all")
        except ValueError as e:
            raise HTTPException(400, str(e))
        if not removed:
            raise HTTPException(404, f"no blocklist entry for {domain!r}")
        return {"ok": True, "removed": True}

    @app.post("/api/hosts/{ip}/isolate", dependencies=[Depends(require_token)])
    def isolate_host(ip: str, body: IsolateBody) -> dict:
        import ipaddress

        try:
            ip_norm = str(ipaddress.ip_address(ip))
        except ValueError:
            raise HTTPException(400, f"invalid IP: {ip!r}")
        if ip_norm in _protected_ips():
            raise HTTPException(
                400, f"{ip_norm} is the gateway or whitelisted and can never be isolated")
        ok, detail = pipeline.policy.isolate_host(
            ip_norm, actor="analyst", reason=body.reason)
        return {"ok": ok, "detail": detail,
                "host": db.query_one("SELECT * FROM hosts WHERE ip=?", (ip_norm,))}

    @app.get("/api/traffic/sites")
    def traffic_sites(range: str = Query("24h"),
                      limit: int = Query(200, ge=1, le=1000),
                      background: bool = Query(False)) -> dict:
        """Per-client *sites* (eTLD+1) from the domains table.

        Subdomains collapse to the registrable site (www./m./cdn. -> the site),
        and OS / tracking / CDN background contacts are hidden unless
        ``background=true``. Domain names only - never full URLs, and never
        evidence of a verified website visit.
        """
        from .domains import (registrable_domain as _reg, is_background as _bg,
                              evidence_rank as _rank)

        start, end, _ = bounds(range)
        rows = db.query(
            """SELECT src_ip, domain, source, category, COUNT(*) AS hits,
                      MIN(ts) AS first_seen, MAX(ts) AS last_seen
               FROM domains WHERE ts>=? AND ts<?
               GROUP BY src_ip, domain, source
               ORDER BY last_seen DESC LIMIT ?""",
            (start, end, limit * 8),
        )

        # Browser-verified sites are used to *prefer/flag* rows, never to invent
        # them - a network contact is still not a verified visit.
        verified: set[str] = set()
        if browser_pairing.is_paired():
            try:
                verified = {r["domain"]
                            for r in db.verified_site_sessions(start, end, 200)}
            except Exception:
                verified = set()

        groups: dict[tuple[str, str], dict] = {}
        for r in rows:
            ip = r["src_ip"]
            if not settings.in_monitored_subnet(ip):
                continue
            site = _reg(r["domain"])
            g = groups.get((ip, site))
            if g is None:
                g = groups[(ip, site)] = {
                    "src_ip": ip, "domain": site, "subdomains": set(),
                    "hits": 0, "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"], "sources": {}, "category": "site",
                }
            g["subdomains"].add(r["domain"])
            g["hits"] += r["hits"]
            src = (r["source"] or "packet").lower()
            g["sources"][src] = g["sources"].get(src, 0) + r["hits"]
            if r["first_seen"] and r["first_seen"] < g["first_seen"]:
                g["first_seen"] = r["first_seen"]
            if r["last_seen"] and r["last_seen"] > g["last_seen"]:
                g["last_seen"] = r["last_seen"]
            if (r["category"] or "site") != "site" and g["category"] == "site":
                g["category"] = r["category"]

        mac_cache: dict[str, str | None] = {}
        items = []
        for g in groups.values():
            # strongest evidence names the row (http > sni > dns/packet)
            src = max(g["sources"], key=lambda s: (_rank(s), g["sources"][s]))
            bg = _bg(g["domain"], src)
            if bg and not background:
                continue
            ip = g["src_ip"]
            if ip not in mac_cache:
                host = db.query_one("SELECT mac FROM hosts WHERE ip=?", (ip,))
                mac_cache[ip] = (host or {}).get("mac")
            items.append({
                "src_ip": ip,
                "mac": mac_cache[ip],
                "domain": g["domain"],
                "subdomains": sorted(g["subdomains"]),
                "hits": g["hits"],
                "first_seen": g["first_seen"],
                "last_seen": g["last_seen"],
                "source": src,
                "category": g["category"],
                "background": bg,
                "verified": g["domain"] in verified,
                "blocked": db.is_blocked(g["domain"], ip),
            })

        # verified first, then user-facing sites, newest first
        items.sort(key=lambda i: (not i["verified"], i["background"],
                                  -(i["last_seen"] or 0)))
        items = items[:limit]
        return {"items": items, "range": range,
                "background": background,
                "verified_available": bool(verified),
                "evidence": "network_contact",
                "warning": "Sites are grouped from DNS/TLS SNI/HTTP Host - domain "
                           "names only; not verified visits."}

    # ------------------------------------------------------------ users page
    @app.get("/api/users")
    def users(range: str = Query("24h"), background: bool = Query(False)) -> dict:
        """All directory users when Active Directory is really connected;
        otherwise only the account running this service is shown."""
        start, end, _ = bounds(range)
        rows = db.users(start, end)
        dir_users: dict[str, dict] = {}
        dir_down = False
        try:
            dir_users = {u["name"]: u for u in pipeline.directory.list_users() if u.get("name")}
            dir_down = pipeline.directory.status()[0] == "down"
        except Exception:
            log.exception("directory list_users failed")
            dir_down = True

        # mock/demo data or an unreachable directory must never look like AD users
        ad_connected = (
            not pipeline.directory.is_demo and not dir_down and bool(dir_users)
        )

        if ad_connected:
            host_by_user = {r["user"]: r for r in rows if r.get("user")}
            items = []
            for name, ad in sorted(dir_users.items()):
                host = host_by_user.get(name) or {}
                items.append({
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname"),
                    "mac": host.get("mac"),
                    "device": _vendor_from_mac(host.get("mac")),
                    "user": name,
                    "risk": host.get("risk") or 0,
                    "flagged_flows": host.get("flagged_flows") or 0,
                    "status": host.get("status") or "active",
                    "last_seen": host.get("last_seen"),
                    "ad_enabled": ad.get("enabled"),
                    "ad_groups": ad.get("groups") or [],
                })
            return {
                "source": pipeline.directory.name,
                "demo": pipeline.directory.is_demo,
                "ad_connected": True,
                "current_user_only": False,
                "users": items,
            }

        # no Active Directory: show the clients seen on the network (e.g. mobile
        # hotspot clients) instead of only the local account. Pulls MAC, risk,
        # network-contact domains and traffic per host so the Users page acts
        # as a client inventory even without a directory connection.
        talkers = {t["ip"]: t for t in db.top_talkers(start, end, limit=1000)}
        from .domains import registrable_domain as _reg

        hosts = db.users(start, end)
        # prefer clients on the monitored subnet; fall back to all seen hosts
        monitored = [h for h in hosts if settings.in_monitored_subnet(h["ip"])]
        if not monitored:
            monitored = hosts
        # cap to a sane number for the UI
        monitored = monitored[:100]
        items = []
        for h in monitored:
            iph = h["ip"]
            dom_rows = db.domains_for_host(start, end, iph, limit=500)
            if background:
                domains = sorted(set(_reg(r["domain"]) for r in dom_rows))
            else:
                domains = sorted(set(_reg(r["domain"]) for r in dom_rows
                                    if (r.get("category") or "site") == "site"))
            t = talkers.get(iph, {})
            items.append({
                "ip": iph,
                "hostname": h.get("hostname"),
                "mac": h.get("mac"),
                "device": _vendor_from_mac(h.get("mac")),
                "user": h.get("user"),
                "risk": h.get("risk") or 0,
                "flagged_flows": h.get("flagged_flows") or 0,
                "status": h.get("status") or "active",
                "last_seen": h.get("last_seen"),
                "ad_enabled": None,
                "ad_groups": [],
                "current_user": iph == _local_identity()[2],
                "domains": domains,
                "inbound_mb": t.get("inbound_mb", 0),
                "outbound_mb": t.get("outbound_mb", 0),
                "flows": t.get("flows", 0),
            })
        # always keep the local account visible even if it has no host row
        account, hostname, local_ip = _local_identity()
        if local_ip and not any(u["ip"] == local_ip for u in items):
            host = db.query_one("SELECT * FROM hosts WHERE ip=?", (local_ip,))
            items.insert(0, {
                "ip": local_ip,
                "hostname": hostname,
                "mac": (host or {}).get("mac"),
                "device": _vendor_from_mac((host or {}).get("mac")),
                "user": account,
                "risk": (host or {}).get("risk") or 0,
                "flagged_flows": (host or {}).get("flagged_flows") or 0,
                "status": (host or {}).get("status") or "active",
                "last_seen": (host or {}).get("last_seen"),
                "ad_enabled": None,
                "ad_groups": [],
                "current_user": True,
                "domains": sorted(set(_reg(r["domain"]) for r in db.domains_for_host(start, end, local_ip, limit=500)
                                      if background or (r.get("category") or "site") == "site")),
                "inbound_mb": talkers.get(local_ip, {}).get("inbound_mb", 0),
                "outbound_mb": talkers.get(local_ip, {}).get("outbound_mb", 0),
                "flows": talkers.get(local_ip, {}).get("flows", 0),
            })
        return {
            "source": "network clients",
            "demo": pipeline.directory.is_demo,
            "ad_connected": False,
            "network_clients": True,
            "current_user_only": False,
            "users": items,
        }

    # --------------------------------------------------------------- AD page
    @app.get("/api/ad/activity")
    def ad_activity(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        bucket = 3600 if range in ("24h", "7d") else max(60, (end - start) // 60)
        rows = db.ad_activity(start, end, bucket=int(bucket))
        return {
            "bucket_s": int(bucket),
            "source": pipeline.directory.name,
            "demo": pipeline.directory.is_demo,
            "buckets": [
                {"ts": r["b"], "success": r["success"] or 0,
                 "failure": r["failure"] or 0, "lockout": r["lockout"] or 0}
                for r in rows
            ],
        }

    @app.get("/api/ad/lockouts")
    def ad_lockouts(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        total = db.scalar(
            "SELECT COUNT(*) FROM ad_events WHERE result='lockout' AND ts>=? AND ts<?",
            (start, end),
        )
        rows = db.query(
            "SELECT * FROM ad_events WHERE result='lockout' AND ts>=? AND ts<? "
            "ORDER BY ts DESC LIMIT 100",
            (start, end),
        )
        return {"items": rows, "total": total, "demo": pipeline.directory.is_demo}

    @app.get("/api/ad/failures")
    def ad_failures(range: str = Query("24h")) -> dict:
        start, end, _ = bounds(range)
        rows = db.query(
            "SELECT src_ip, COUNT(*) AS count, MAX(ts) AS last_seen FROM ad_events "
            "WHERE result='failure' AND ts>=? AND ts<? GROUP BY src_ip "
            "ORDER BY count DESC LIMIT 10",
            (start, end),
        )
        return {"items": rows, "demo": pipeline.directory.is_demo}

    # --------------------------------------------------------------- reports
    @app.get("/api/reports/summary")
    def report_summary(
        range: str = Query("24h"),
        from_: str | None = Query(None, alias="from"),
        to: str | None = Query(None),
    ) -> dict:
        """Summary for an explicit ?from=&to= window, or ?range= when omitted."""
        end = parse_ts(to, time.time())
        start = parse_ts(from_, end - range_seconds(range if range in
                                                    ("1h", "6h", "24h", "7d") else "24h"))
        if start >= end:
            raise HTTPException(400, "'from' must be before 'to'")
        out = db.report_summary(start, end)
        out["start"], out["end"] = start, end
        return out

    @app.get("/api/reports/export.csv")
    def export_csv(range: str = Query("24h"), what: str = Query("flows")) -> Response:
        start, end, _ = bounds(range)
        if what == "incidents":
            rows = db.export_incidents(start, end)
            fields = ["time", "src_ip", "pattern", "max_score", "flow_count",
                      "suricata_match", "status"]
        else:
            rows = db.export_flows(start, end)
            fields = ["time", "src_ip", "dst_ip", "src_port", "dst_port", "proto",
                      "bytes", "packets", "attack_score", "predicted_class"]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition":
                    f'attachment; filename="sentinelnet-{what}-{int(time.time())}.csv"'
            },
        )

    # -------------------------------------------------------------- settings
    @app.get("/api/settings")
    def get_settings() -> dict:
        return {
            "platform": settings.platform,
            "capture": {
                "interface": settings.capture.interface,
                "monitored_subnet": settings.capture.monitored_subnet,
                "capture_filter": settings.capture.capture_filter,
            },
            "thresholds": settings.thresholds.model_dump(),
            "policy": settings.policy.model_dump(),
            "response": settings.response.model_dump(),
            "domain_block": settings.domain_block.model_dump(),
            "directory": {"provider": settings.directory.provider},
            "notifications": {
                "webhook_configured": bool(settings.notifications.webhook_url),
            },
            "server": {
                "host": settings.server.host,
                "port": settings.server.port,
                "token_configured": bool(settings.server.api_token),
            },
            "ui": settings.ui.model_dump(),
        }

    @app.get("/api/topology")
    def topology() -> dict:
        """Where isolation can (cannot) actually reach - honest per adapter."""
        eff, note = pipeline.adapter.inline_effective(
            settings.response.topology,
            settings.capture.monitored_subnet)
        return {
            "platform": settings.platform,
            "adapter": settings.response.adapter,
            "dry_run": settings.response.dry_run,
            "topology": settings.response.topology,
            "inline_effective": eff,
            "note": note,
            "interface": settings.capture.interface,
            "monitored_subnet": settings.capture.monitored_subnet,
        }

    @app.put("/api/settings", dependencies=[Depends(require_token)])
    async def put_settings(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "body must be JSON")
        if not isinstance(body, dict):
            raise HTTPException(400, "body must be a JSON object")
        try:
            settings.save_values(body)
        except ValueError as e:
            raise HTTPException(400, str(e))
        # apply the new thresholds/dry-run to the running pipeline
        db._alert_threshold = settings.thresholds.alert
        pipeline.adapter.dry_run = settings.response.dry_run
        hub.broadcast({"type": "health", "data": pipeline.health.snapshot()})
        hub.broadcast({"type": "settings", "data": get_settings()})
        return get_settings()

    # ----------------------------------------------------------------- ingest
    @app.post("/api/ingest/ad-events", dependencies=[Depends(require_token)])
    async def ingest_ad_events(request: Request) -> dict:
        if not settings.server.api_token:
            raise HTTPException(
                400, "set server.api_token (or SENTINELNET_API_TOKEN) before ingesting"
            )
        if pipeline.directory.name != "winevent":
            raise HTTPException(
                400, "directory.provider must be 'winevent' to ingest AD events"
            )
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "body must be JSON")
        events = body if isinstance(body, list) else body.get("events", [])
        if not isinstance(events, list):
            raise HTTPException(400, "'events' must be a list")
        stored, errors = 0, 0
        for ev in events:
            try:
                pipeline.directory.ingest(ev)
                stored += 1
            except (ValueError, TypeError, KeyError):
                errors += 1
        return {"stored": stored, "rejected": errors}

    # -------------------------------------------------------------- simulate
    @app.post("/api/simulate/run", dependencies=[Depends(require_token)])
    async def simulate_run(request: Request) -> dict:
        """Run a safe simulated-attack scenario against the LIVE pipeline.

        Always dry-run (never touches a real firewall), always uses TEST-NET-1
        IPs, always purges its own rows + releases any isolation afterwards.
        Body: {"scenario": "all|benign|port_scan|...", "score": 0.9|None}

        The CPU-bound simulation runs in the threadpool (run_in_threadpool)
        so the websocket/HTTP event loop stays responsive while it runs.
        """
        from starlette.concurrency import run_in_threadpool

        from .simulation import SCENARIOS, Simulator

        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(400, "body must be a JSON object")
        scenario = str(body.get("scenario", "all"))
        if scenario not in SCENARIOS:
            raise HTTPException(400, f"unknown scenario: {scenario!r}")
        score = body.get("score")
        if score is not None:
            try:
                score = float(score)
            except (TypeError, ValueError):
                raise HTTPException(400, "score must be a number or null")
            if not 0.0 <= score <= 1.0:
                raise HTTPException(400, "score must be 0..1")

        def _execute() -> dict:
            sim = Simulator(pipeline, settings, score=score, allow_live=False)
            report = sim.run([scenario])
            report.cleanup = sim.cleanup(report)
            return report.as_dict()

        try:
            return await run_in_threadpool(_execute)
        except RuntimeError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/simulate/cleanup", dependencies=[Depends(require_token)])
    def simulate_cleanup() -> dict:
        """Purge leftover simulation rows and remove residual TEST-NET-1 rules.

        Deliberately never calls adapter.cleanup_all(): that would release
        isolations for real hosts too. Only rules/state for 192.0.2.x IPs -
        the simulation's own address space - are touched.
        """
        from .simulation import TEST_NET_PREFIX

        purged = db.purge_test_artifacts(TEST_NET_PREFIX)
        released = []
        for row in db.query(
                "SELECT ip FROM hosts WHERE ip LIKE ? AND status='isolated'",
                (TEST_NET_PREFIX + "%",)):
            try:
                ok, detail = pipeline.adapter.release(row["ip"])
                released.append(f"{row['ip']}: {detail}")
            except Exception as e:
                released.append(f"{row['ip']}: error {e}")
        adapter = pipeline.adapter
        try:
            residual_before = adapter.residual_rules()
        except Exception:
            residual_before = []
        test_rules = [ip for ip in residual_before if ip.startswith(TEST_NET_PREFIX)]
        if test_rules:
            for ip in test_rules:
                try:
                    _ok, detail = adapter.release(ip)
                    released.append(f"{ip}: {detail}")
                except Exception as e:
                    released.append(f"{ip}: error {e}")
            detail = f"released {len(test_rules)} residual test rule(s)"
        else:
            detail = "no residual test isolation rules"
        try:
            residual_after = adapter.residual_rules()
        except Exception:
            residual_after = test_rules
        return {"purged_rows": purged, "released": released,
                "adapter_cleanup": detail, "adapter_ok": True,
                "residual_after": residual_after,
                "residual_test_after": [
                    ip for ip in residual_after if ip.startswith(TEST_NET_PREFIX)]}

    # ------------------------------------------------------------------- WS
    @app.websocket("/ws/live")
    async def ws_live(ws: WebSocket) -> None:
        await hub.connect(ws)
        try:
            await ws.send_json({
                "type": "hello",
                "data": {
                    "mode": mode,
                    "demo": mode == "demo",
                    "health": pipeline.health.snapshot(),
                    "thresholds": settings.thresholds.model_dump(),
                    "recent_incidents": db.incidents(
                        time.time() - 86400, time.time(), limit=10
                    ),
                },
            })
            while True:
                await ws.receive_text()  # client pings / ignore
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            hub.disconnect(ws)

    # ------------------------------------------------------------ static last
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
    return app
