"""AD auth events from Windows Event Log, forwarded to POST /api/ingest/ad-events.

Events land in the `ad_events` table; this provider just reads them back.
Required events: 4624 success, 4625 failure, 4740 lockout (4768/4769/4771 optional).
"""
from __future__ import annotations

import time

from ..db import Database
from .base import DirectoryProvider

RESULT_BY_EVENT = {4624: "success", 4625: "failure", 4740: "lockout",
                   4768: "success", 4769: "success", 4771: "failure"}


class WinEventDirectoryProvider(DirectoryProvider):
    name = "winevent"

    def __init__(self, db: Database):
        self.db = db

    def list_users(self) -> list[dict]:
        rows = self.db.query(
            "SELECT DISTINCT account AS name FROM ad_events WHERE account IS NOT NULL"
        )
        return [
            {"name": r["name"], "enabled": True, "groups": []}
            for r in rows
            if r["name"]
        ]

    def list_computers(self) -> list[dict]:
        rows = self.db.query(
            "SELECT DISTINCT host AS name, MAX(ts) AS last_seen FROM ad_events "
            "WHERE host IS NOT NULL GROUP BY host"
        )
        return [
            {"name": r["name"], "os": None, "last_seen": r["last_seen"], "trusted": True}
            for r in rows
            if r["name"]
        ]

    def auth_events(self, since: float) -> list[dict]:
        return self.db.query(
            "SELECT ts, event_id, account, host, src_ip, result FROM ad_events "
            "WHERE ts>=? ORDER BY ts",
            (since,),
        )

    def lockouts(self, since: float) -> list[dict]:
        return self.db.query(
            "SELECT ts, event_id, account, host, src_ip, result FROM ad_events "
            "WHERE result='lockout' AND ts>=? ORDER BY ts",
            (since,),
        )

    def ingest(self, event: dict) -> int:
        """Called by the token-protected ingest endpoint."""
        eid = int(event.get("event_id") or 0)
        if eid not in RESULT_BY_EVENT:
            raise ValueError(f"unsupported event_id {eid}")
        return self.db.insert_ad_event(
            {
                "ts": float(event.get("ts") or time.time()),
                "event_id": eid,
                "account": event.get("account"),
                "host": event.get("host"),
                "src_ip": event.get("src_ip"),
                "result": event.get("result") or RESULT_BY_EVENT[eid],
            }
        )

    def status(self) -> tuple[str, str]:
        last = self.db.scalar("SELECT MAX(ts) FROM ad_events", (), default=None)
        if not last:
            return "degraded", "no AD events ingested yet"
        age = time.time() - last
        if age > 300:
            return "degraded", f"last AD event {int(age)}s ago"
        return "ok", "receiving forwarded AD events"
