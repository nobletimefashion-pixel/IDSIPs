"""Seeded demo directory for development machines with no domain.

When this provider is active every AD widget must show a "Demo data" badge.
Never present mock data as real.
"""
from __future__ import annotations

import random
import time

from .base import DirectoryProvider

USERS = [
    {"name": "CORP\\alice", "enabled": True, "groups": ["Domain Users", "Finance"]},
    {"name": "CORP\\bob", "enabled": True, "groups": ["Domain Users", "IT"]},
    {"name": "CORP\\carol", "enabled": True, "groups": ["Domain Users"]},
    {"name": "CORP\\dave", "enabled": False, "groups": ["Domain Users"]},
    {"name": "CORP\\erin", "enabled": True, "groups": ["Domain Admins"]},
    {"name": "CORP\\svc_backup", "enabled": True, "groups": ["Domain Users", "Backup Ops"]},
]

COMPUTERS = [
    {"name": "WS-01", "os": "Windows 11 Pro", "trusted": True},
    {"name": "WS-02", "os": "Windows 10 Pro", "trusted": True},
    {"name": "WS-03", "os": "Windows 11 Pro", "trusted": True},
    {"name": "FILE-SRV", "os": "Windows Server 2022", "trusted": True},
    {"name": "DC01", "os": "Windows Server 2022", "trusted": True},
    {"name": "LAB-PC14", "os": "Windows 10 Pro", "trusted": False},
]


class MockDirectoryProvider(DirectoryProvider):
    name = "mock"
    is_demo = True

    def __init__(self, seed: int = 1337):
        self._rng = random.Random(seed)

    def list_users(self) -> list[dict]:
        return [dict(u) for u in USERS]

    def list_computers(self) -> list[dict]:
        return [dict(c) for c in COMPUTERS]

    def auth_events(self, since: float) -> list[dict]:
        """Deterministic synthetic Security-log events since `since`."""
        now = time.time()
        rng = random.Random(int(since // 300))  # stable per 5-minute bucket
        events: list[dict] = []
        t = now - (now - since) % 300
        # business-hours shaped volume, like the design's AD chart
        while t <= now:
            hour = time.localtime(t).tm_hour
            base = 6 if 8 <= hour <= 18 else 1
            for _ in range(base + rng.randint(0, 4)):
                user = USERS[rng.randrange(len(USERS))]
                comp = COMPUTERS[rng.randrange(len(COMPUTERS))]
                r = rng.random()
                if r < 0.06:
                    result, event_id = "lockout", 4740
                elif r < 0.28:
                    result, event_id = "failure", 4625
                else:
                    result, event_id = "success", 4624
                events.append(
                    {
                        "ts": t + rng.random() * 280,
                        "event_id": event_id,
                        "account": user["name"],
                        "host": comp["name"],
                        "src_ip": f"10.0.0.{rng.randint(10, 60)}",
                        "result": result,
                    }
                )
            t += 300
        events.sort(key=lambda e: e["ts"])
        return events

    def lockouts(self, since: float) -> list[dict]:
        return [e for e in self.auth_events(since) if e["result"] == "lockout"]

    def status(self) -> tuple[str, str]:
        return "ok", "mock AD provider"
