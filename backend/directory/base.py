"""DirectoryProvider interface: Active Directory is read-only and optional."""
from __future__ import annotations

from abc import ABC, abstractmethod


class DirectoryProvider(ABC):
    name = "base"
    is_demo = False

    @abstractmethod
    def list_users(self) -> list[dict]:
        """[{name, enabled, last_logon, groups}]"""

    @abstractmethod
    def list_computers(self) -> list[dict]:
        """[{name, os, last_seen, trusted}]"""

    @abstractmethod
    def auth_events(self, since: float) -> list[dict]:
        """[{ts, event_id, account, host, src_ip, result}] result: success|failure|lockout"""

    @abstractmethod
    def lockouts(self, since: float) -> list[dict]:
        ...

    @abstractmethod
    def status(self) -> tuple[str, str]:
        """('ok'|'degraded'|'down', reason)"""
