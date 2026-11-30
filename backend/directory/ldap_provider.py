"""Real AD over LDAP (read-only service account).

Credentials come from environment variables only - never config.yaml, never
the repo: SENTINELNET_LDAP_SERVER, SENTINELNET_LDAP_BIND_DN,
SENTINELNET_LDAP_PASSWORD, SENTINELNET_LDAP_BASE_DN.
"""
from __future__ import annotations

import logging
import os
import time

from .base import DirectoryProvider

log = logging.getLogger("sentinelnet.ldap")


class LdapDirectoryProvider(DirectoryProvider):
    name = "ldap"

    def __init__(self):
        self.server = os.environ.get("SENTINELNET_LDAP_SERVER", "")
        self.bind_dn = os.environ.get("SENTINELNET_LDAP_BIND_DN", "")
        self.password = os.environ.get("SENTINELNET_LDAP_PASSWORD", "")
        self.base_dn = os.environ.get("SENTINELNET_LDAP_BASE_DN", "")
        self._conn = None
        self._error: str | None = None

    # ------------------------------------------------------------------ conn
    def _connect(self):
        if self._conn is not None:
            return self._conn
        if not (self.server and self.bind_dn and self.base_dn):
            self._error = (
                "LDAP not configured (set SENTINELNET_LDAP_SERVER / "
                "SENTINELNET_LDAP_BIND_DN / SENTINELNET_LDAP_BASE_DN)"
            )
            return None
        try:
            from ldap3 import ALL, Connection, Server
        except ImportError:
            self._error = "ldap3 is not installed (pip install ldap3)"
            return None
        try:
            server = Server(self.server, get_info=ALL)
            self._conn = Connection(
                server,
                user=self.bind_dn,
                password=self.password,
                read_only=True,
                receive_timeout=5,
            )
            if not self._conn.bind():
                self._error = f"LDAP bind failed: {self._conn.result}"
                self._conn = None
            else:
                self._error = None
        except Exception as e:
            self._error = f"LDAP connection failed: {e}"
            self._conn = None
        return self._conn

    def _search(self, search_filter: str, attributes: list[str]) -> list[dict]:
        conn = self._connect()
        if not conn:
            return []
        try:
            conn.search(
                self.base_dn,
                search_filter,
                attributes=attributes,
                size_limit=2000,
            )
            out = []
            for e in conn.entries:
                d = {}
                for a in attributes:
                    v = e[a].value if hasattr(e, "__getitem__") else None
                    d[a] = str(v) if v is not None else None
                out.append(d)
            return out
        except Exception as e:
            self._error = f"LDAP search failed: {e}"
            return []

    # ------------------------------------------------------------------ API
    def list_users(self) -> list[dict]:
        rows = self._search(
            "(&(objectClass=user)(objectCategory=person))",
            ["sAMAccountName", "userAccountControl", "memberOf", "lastLogonTimestamp"],
        )
        out = []
        for r in rows:
            uac = int(r.get("userAccountControl") or 0)
            out.append(
                {
                    "name": r.get("sAMAccountName"),
                    "enabled": not (uac & 2),
                    "groups": [
                        g.split(",")[0].removeprefix("CN=")
                        for g in (r.get("memberOf") or "").split(";")
                        if g
                    ],
                    "last_logon": r.get("lastLogonTimestamp"),
                }
            )
        return out

    def list_computers(self) -> list[dict]:
        rows = self._search(
            "(objectClass=computer)",
            ["name", "operatingSystem", "lastLogonTimestamp"],
        )
        return [
            {
                "name": r.get("name"),
                "os": r.get("operatingSystem"),
                "last_seen": r.get("lastLogonTimestamp"),
                "trusted": True,
            }
            for r in rows
        ]

    def auth_events(self, since: float) -> list[dict]:
        # Auth events come from the DC Security log (winevent provider), not LDAP.
        return []

    def lockouts(self, since: float) -> list[dict]:
        return []

    def status(self) -> tuple[str, str]:
        if self._connect() is None:
            return "down", self._error or "LDAP unavailable"
        return "ok", f"LDAP connected to {self.server}"
