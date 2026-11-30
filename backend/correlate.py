"""Join Suricata alerts to ML-scored flows (5-tuple either direction, +/-5 s)."""
from __future__ import annotations

import threading
import time
from collections import deque

from .db import Database

WINDOW_S = 5.0


def _match(
    a: tuple[str, str, int, int, str],
    b: tuple[str, str, int, int, str],
) -> bool:
    """5-tuple match in either direction."""
    if a[4] != b[4]:
        return False
    fwd = (a[0], a[2], a[1], a[3])
    rev = (a[1], a[3], a[0], a[2])
    other = (b[0], b[2], b[1], b[3])
    return fwd == other or rev == other


class Correlator:
    """Keeps a short window of both sides so late events still link up."""

    def __init__(self, db: Database, window_s: float = WINDOW_S):
        self.db = db
        self.window_s = window_s
        self._alerts: deque[dict] = deque(maxlen=5000)
        self._flows: deque[dict] = deque(maxlen=5000)
        self._lock = threading.Lock()

    # ------------------------------------------------------------- new alert
    def on_alert(self, alert: dict) -> list[int]:
        """alert row (with id). Returns flow ids it links to."""
        linked: list[int] = []
        with self._lock:
            self._alerts.append(alert)
            flows = list(self._flows)
        ats = alert["ts"]
        atuple = (
            alert.get("src_ip") or "",
            alert.get("dst_ip") or "",
            alert.get("src_port") or 0,
            alert.get("dst_port") or 0,
            "TCP",
        )
        for fl in flows:
            if abs(fl["ts_end"] - ats) > self.window_s:
                continue
            ftuple = (fl["src_ip"], fl["dst_ip"], fl["src_port"] or 0, fl["dst_port"] or 0, fl["proto"])
            if _match(atuple, ftuple):
                self.db.link_flow_alert(fl["id"], alert["id"])
                if fl.get("incident_id"):
                    self.db.mark_suricata_match(fl["incident_id"])
                linked.append(fl["id"])
        return linked

    # -------------------------------------------------------------- new flow
    def on_flow(
        self,
        flow_id: int,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: str,
        ts_end: float,
        incident_id: int | None = None,
    ) -> list[int]:
        """Flow row already stored. Returns alert ids it links to."""
        flow = {
            "id": flow_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto,
            "ts_end": ts_end,
            "incident_id": incident_id,
        }
        linked: list[int] = []
        with self._lock:
            self._flows.append(flow)
            alerts = list(self._alerts)
        ftuple = (src_ip, dst_ip, src_port or 0, dst_port or 0, proto)
        for al in alerts:
            if abs(al["ts"] - ts_end) > self.window_s:
                continue
            atuple = (
                al.get("src_ip") or "",
                al.get("dst_ip") or "",
                al.get("src_port") or 0,
                al.get("dst_port") or 0,
                "TCP",
            )
            if _match(atuple, ftuple):
                self.db.link_flow_alert(flow_id, al["id"])
                if incident_id:
                    self.db.mark_suricata_match(incident_id)
                linked.append(al["id"])
        return linked

    def prime_from_db(self, seconds: float = 300) -> None:
        """Load recent alerts so a freshly started backend still correlates."""
        since = time.time() - seconds
        for a in self.db.recent_alerts(since):
            with self._lock:
                self._alerts.append(a)
