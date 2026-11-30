"""Confidence tiers -> actions (the SOAR part).

Low  (score < A)  : log only.
Medium (A..B)     : incident 'awaiting_approval' - an analyst decides.
High (>= B)       : auto-isolate (unless whitelisted or dry-run), notify.

No action is taken on a single flow: at least policy.min_flagged_flows flagged
flows from one source inside policy.window_s are required first.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from collections import defaultdict, deque
from typing import Callable

from .db import Database
from .detector.base import Detection
from .response.base import ResponseAdapter, ResponseError
from .sensors.flow_aggregator import ClosedFlow
from .settings import Settings

log = logging.getLogger("sentinelnet.policy")

OPEN_STATUSES = ("awaiting_approval", "isolated")


class PolicyEngine:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        adapter: ResponseAdapter,
        broadcast: Callable[[dict], None] | None = None,
    ):
        self.settings = settings
        self.db = db
        self.health_provider: Callable[[], dict] | None = None
        self.adapter = adapter
        self.broadcast = broadcast or (lambda msg: None)
        self._flagged: dict[str, deque[float]] = defaultdict(deque)
        self._window_max: dict[str, float] = {}
        self._host_meta: dict[str, dict] = {}
        self._last_host_upsert: dict[str, float] = {}
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- tiers
    def tier(self, score: float) -> str:
        if score >= self.settings.thresholds.isolate:
            return "high"
        if score >= self.settings.thresholds.alert:
            return "medium"
        return "low"

    def _prune(self, ip: str, now: float) -> None:
        q = self._flagged[ip]
        while q and now - q[0] > self.settings.policy.window_s:
            q.popleft()
        if not q:
            self._window_max.pop(ip, None)

    # -------------------------------------------------------- host bookkeeping
    def update_host(self, flow: ClosedFlow, score: float, flagged: bool, ts: float | None = None) -> None:
        ip = flow.src_ip
        now = ts or time.time()
        meta = self._host_meta.setdefault(
            ip, {"flagged": 0, "max_score": 0.0, "last_seen": now}
        )
        meta["last_seen"] = max(meta["last_seen"], now)
        if flagged:
            meta["flagged"] += 1
            meta["max_score"] = max(meta["max_score"], score)
        # write-through, throttled for benign flows so live capture stays cheap
        if flagged or now - self._last_host_upsert.get(ip, 0.0) > 30.0:
            self._last_host_upsert[ip] = now
            self.db.upsert_host(
                {
                    "ip": ip,
                    "hostname": None,
                    "user": None,
                    "last_seen": now,
                    "risk": round(meta["max_score"], 3),
                    "flagged_flows": meta["flagged"],
                    "status": self._host_status(ip),
                    "isolated_until": self._host_until(ip),
                }
            )

    def _host_status(self, ip: str) -> str:
        row = self.db.query_one("SELECT status FROM hosts WHERE ip=?", (ip,))
        return row["status"] if row else "active"

    def _host_until(self, ip: str) -> float | None:
        row = self.db.query_one("SELECT isolated_until FROM hosts WHERE ip=?", (ip,))
        return row["isolated_until"] if row else None

    # ------------------------------------------------------------- evaluation
    def evaluate(self, flow: ClosedFlow, det: Detection) -> dict | None:
        """One scored flow in; maybe one incident out."""
        score = det.attack_score
        now = flow.end_ts or time.time()
        tier = self.tier(score)
        self.update_host(flow, score, flagged=tier != "low", ts=now)

        if tier == "low":
            return None  # log only - flows themselves are already stored

        with self._lock:
            q = self._flagged[flow.src_ip]
            q.append(now)
            self._prune(flow.src_ip, now)
            count = len(q)
            max_score = max(self._window_max.get(flow.src_ip, 0.0), score)
            self._window_max[flow.src_ip] = max_score
            enough = count >= self.settings.policy.min_flagged_flows

        if not enough:
            return None  # require a small window before escalating

        effective_tier = "high" if max_score >= self.settings.thresholds.isolate else "medium"
        return self._escalate(flow, det, max_score, effective_tier, count, now)

    def _escalate(
        self,
        flow: ClosedFlow,
        det: Detection,
        score: float,
        tier: str,
        flow_count: int,
        now: float,
    ) -> dict:
        ip = flow.src_ip
        incident = self._find_open_incident(ip)
        if incident:
            self.db.update_incident_stats(incident["id"], score)
            incident = self.db.incident_by_id(incident["id"])
        else:
            new_id = self.db.insert_incident(
                {
                    "ts": now,
                    "src_ip": ip,
                    "pattern": det.predicted_class,
                    "max_score": round(score, 4),
                    "flow_count": flow_count,
                    "suricata_match": 0,
                    "status": "logged",
                }
            )
            # surface the source's recent network contacts so the analyst can
            # click Block - nothing is auto-blocked here
            try:
                related = self.db.related_domains_for(
                    ip, self.settings.policy.window_s, now)
                if related:
                    self.db.set_related_domains(new_id, related)
            except Exception:
                log.exception("related_domains lookup failed")
            incident = self.db.incident_by_id(new_id)

        whitelisted = ip in self.settings.response.whitelist
        effective, topo_note = self.adapter.inline_effective(
            self.settings.response.topology,
            self.settings.capture.monitored_subnet)

        if tier == "high" and whitelisted:
            self.db.set_incident_status(incident["id"], "logged")
            self._audit(ip, "skip_whitelist", "auto", score,
                        "whitelisted IP is never auto-isolated")
            detail = "whitelisted - not isolated"
        elif tier == "high":
            applied, detail = self._isolate(ip, score, actor="auto")
            self.db.set_incident_status(incident["id"], "isolated")
            self._audit(ip, "isolate", "auto", score, detail)
            self._notify(
                f"SentinelNet: isolated {ip} "
                f"({det.predicted_class}, score {score:.2f}, dry_run={self.adapter.dry_run})"
            )
            if not effective and not self.adapter.dry_run:
                log.warning(
                    "isolation on %s is ADVISORY ONLY - %s", ip, topo_note)
        else:  # medium
            self.db.set_incident_status(incident["id"], "awaiting_approval")
            self._audit(ip, "escalate", "auto", score,
                        "awaiting analyst approval (medium confidence)")
            detail = "awaiting approval"

        incident = self.db.incident_by_id(incident["id"])
        incident["topology_note"] = topo_note
        incident["inline_effective"] = effective
        msg = {"type": "incident", "data": incident}
        self.broadcast(msg)
        log.info(
            "incident #%s %s tier=%s score=%.3f class=%s detail=%s",
            incident["id"], ip, tier, score, det.predicted_class, detail,
        )
        return incident

    def _find_open_incident(self, ip: str) -> dict | None:
        return self.db.query_one(
            "SELECT * FROM incidents WHERE src_ip=? AND status IN (?,?) "
            "ORDER BY ts DESC LIMIT 1",
            (ip, *OPEN_STATUSES),
        )

    # ------------------------------------------------------- analyst actions
    def approve(self, incident_id: int, analyst: str) -> tuple[bool, str]:
        inc = self.db.incident_by_id(incident_id)
        if not inc:
            return False, "incident not found"
        if inc["status"] != "awaiting_approval":
            return False, f"incident is '{inc['status']}', not awaiting approval"
        applied, detail = self._isolate(inc["src_ip"], inc["max_score"] or 0.0,
                                        actor=f"analyst:{analyst}")
        self.db.set_incident_status(incident_id, "isolated")
        self._audit(inc["src_ip"], "isolate", f"analyst:{analyst}",
                    inc["max_score"], detail)
        self.broadcast({"type": "incident", "data": self.db.incident_by_id(incident_id)})
        return applied, detail

    def deny(self, incident_id: int, analyst: str) -> tuple[bool, str]:
        inc = self.db.incident_by_id(incident_id)
        if not inc:
            return False, "incident not found"
        if inc["status"] != "awaiting_approval":
            return False, f"incident is '{inc['status']}', not awaiting approval"
        self.db.set_incident_status(incident_id, "denied")
        self._audit(inc["src_ip"], "deny", f"analyst:{analyst}", inc["max_score"],
                    "analyst denied the suggested action")
        self.broadcast({"type": "incident", "data": self.db.incident_by_id(incident_id)})
        return True, "denied"

    def release_host(self, ip: str, actor: str) -> tuple[bool, str]:
        try:
            applied, detail = self.adapter.release(ip)
        except ResponseError as e:
            return False, str(e)
        self.db.set_host_status(ip, "active", None)
        for inc in self.db.query(
            "SELECT id FROM incidents WHERE src_ip=? AND status='isolated'", (ip,)
        ):
            self.db.set_incident_status(inc["id"], "released")
        self._audit(ip, "release", actor, None, detail)
        self.broadcast({"type": "health", "data": self.health_snapshot()})
        return applied, detail

    def expire_isolations(self, now: float | None = None) -> int:
        """Isolation auto-expires after response.isolation_ttl_min."""
        now = now or time.time()
        expired = self.db.query(
            "SELECT ip, isolated_until FROM hosts "
            "WHERE status='isolated' AND isolated_until IS NOT NULL AND isolated_until<?",
            (now,),
        )
        for row in expired:
            self.release_host(row["ip"], actor="auto:ttl")
            self._audit(row["ip"], "expire", "auto", None,
                        f"isolation TTL expired after "
                        f"{self.settings.response.isolation_ttl_min} min")
        return len(expired)

    def isolate_host(self, ip: str, actor: str, reason: str = "") -> tuple[bool, str]:
        """Manual isolation (dashboard 'Isolate client'). Uses the exact same
        path as automatic isolation (_isolate), so dry_run and TTL behave
        identically. The caller is responsible for the whitelist check."""
        applied, detail = self._isolate(ip, 0.0, actor=actor)
        if reason:
            detail = f"{detail} | reason: {reason}" if detail else f"reason: {reason}"
        self._audit(ip, "isolate", actor, None, detail)
        self.broadcast({"type": "health", "data": self.health_snapshot()})
        log.info("manual isolation of %s by %s: %s", ip, actor, detail)
        return applied, detail

    # -------------------------------------------------------------- plumbing
    def _isolate(self, ip: str, score: float, actor: str) -> tuple[bool, str]:
        try:
            applied, detail = self.adapter.isolate(ip)
        except ResponseError as e:
            return False, str(e)
        if applied:
            until = time.time() + self.settings.response.isolation_ttl_min * 60
            self.db.set_host_status(ip, "isolated", until)
            effective, topo_note = self.adapter.inline_effective(
                self.settings.response.topology,
                self.settings.capture.monitored_subnet)
            if not effective and not self.adapter.dry_run:
                # keep the audit trail honest about WHERE the block applies
                detail += f" | ADVISORY ONLY - {topo_note}"
        return applied, detail

    def _audit(self, ip: str, action: str, actor: str, score: float | None, detail: str) -> None:
        self.db.insert_audit(
            {
                "ts": time.time(),
                "ip": ip,
                "action": action,
                "actor": actor,
                "score": round(score, 4) if score is not None else None,
                "dry_run": self.adapter.dry_run,
                "detail": detail,
            }
        )

    def _notify(self, text: str) -> None:
        url = self.settings.notifications.webhook_url
        if not url:
            return

        def _send() -> None:
            try:
                req = urllib.request.Request(
                    url,
                    data=json.dumps({"text": text}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    log.info("webhook notified (%s)", resp.status)
            except Exception as e:
                log.warning("webhook failed: %s", e)

        threading.Thread(target=_send, name="webhook", daemon=True).start()

    def health_snapshot(self) -> dict:
        # prefer the pipeline's full health snapshot so the dashboard sidebar
        # never receives a partial payload it cannot render
        if self.health_provider is not None:
            try:
                return self.health_provider()
            except Exception:  # pragma: no cover - fall back to adapter info
                log.exception("health_provider failed")
        adapter_mode = "live" if not self.adapter.dry_run else "dry-run"
        return {"adapter": self.adapter.name, "mode": adapter_mode}
