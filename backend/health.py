"""Per-component health: ok | degraded | down, with an honest reason."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:  # pragma: no cover
    from .db import Database
    from .detector.base import Detector
    from .directory.base import DirectoryProvider
    from .response.base import ResponseAdapter
    from .response.domain_blocker import DomainBlocker
    from .sensors.suricata_tail import SuricataTailer
    from .sensors.tshark_capture import TsharkCapture
    from .settings import Settings

ORDER = {"ok": 0, "degraded": 1, "down": 2}


class HealthMonitor:
    def __init__(
        self,
        settings: "Settings",
        db: "Database",
        detector: "Detector",
        mode: str,
        capture: "TsharkCapture | None" = None,
        tailer: "SuricataTailer | None" = None,
        adapter: "ResponseAdapter | None" = None,
        directory: "DirectoryProvider | None" = None,
        domain_blocker: "DomainBlocker | None" = None,
    ):
        self.settings = settings
        self.db = db
        self.detector = detector
        self.mode = mode
        self.capture = capture
        self.tailer = tailer
        self.adapter = adapter
        self.directory = directory
        self.domain_blocker = domain_blocker
        self.started_at = time.time()
        self._last: dict | None = None
        self.on_change: Callable[[dict], None] | None = None

    # -------------------------------------------------------------- snapshot
    def components(self) -> dict[str, dict]:
        comps: dict[str, dict] = {}

        if self.capture is not None:
            st, reason = self.capture.status(self.mode)
        elif self.mode == "demo":
            st, reason = "ok", "demo mode: capture not used"
        else:
            st, reason = "down", "capture not started"
        comps["tshark"] = {"status": st, "reason": reason}

        if self.tailer is not None:
            st, reason = self.tailer.status(self.mode)
        elif self.mode == "demo":
            st, reason = "ok", "demo mode: Suricata not used"
        elif self.mode == "pcap":
            st, reason = "degraded", "pcap replay: Suricata not attached"
        else:
            st, reason = "down", "eve.json tailer not started"
        comps["suricata"] = {"status": st, "reason": reason}

        st, reason = self.detector.status()
        comps["model"] = {"status": st, "reason": reason}

        if self.db.ping():
            comps["database"] = {"status": "ok", "reason": f"sqlite {self.settings.db_path.name}"}
        else:
            comps["database"] = {"status": "down", "reason": "database not reachable"}

        if self.adapter is not None:
            mode = "LIVE isolation" if not self.adapter.dry_run else "dry-run isolation"
            effective, topo_note = self.adapter.inline_effective(
                self.settings.response.topology,
                self.settings.capture.monitored_subnet)
            reason = f"{self.adapter.name} · {mode}"
            status = "ok"
            if not self.adapter.dry_run and not effective:
                # honest: a LIVE adapter that cannot actually block the client
                # is a degraded posture, not an ok one
                status = "degraded"
                reason += f" · ADVISORY ONLY ({topo_note})"
            else:
                reason += f" · {topo_note}"
            comps["response"] = {
                "status": status,
                "reason": reason,
                "inline_effective": effective,
                "topology": self.settings.response.topology,
            }
        if self.directory is not None:
            st, reason = self.directory.status()
            if self.directory.is_demo:
                reason = f"{reason} (demo data)"
            comps["directory"] = {"status": st, "reason": reason}
        if self.domain_blocker is not None:
            comps["domain_block"] = self.domain_blocker.status()
        return comps

    def snapshot(self) -> dict:
        comps = self.components()
        overall = "ok"
        for c in comps.values():
            if ORDER[c["status"]] > ORDER[overall]:
                overall = c["status"]
        return {
            "status": overall,
            "mode": self.mode,
            "components": comps,
            "dry_run": self.settings.response.dry_run,
            "adapter": self.adapter.name if self.adapter else "noop",
            "demo": self.mode == "demo",
            "ts": time.time(),
            "uptime_s": int(time.time() - self.started_at),
        }

    def poll(self) -> dict:
        """Recompute; fire on_change only when the overall status flips."""
        snap = self.snapshot()
        changed = self._last is None or self._last["status"] != snap["status"]
        if changed and self.on_change:
            self.on_change(snap)
        self._last = snap
        return snap
