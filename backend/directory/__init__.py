"""Directory provider factory (selected by config.yaml: directory.provider)."""
from __future__ import annotations

from ..db import Database
from ..settings import Settings
from .base import DirectoryProvider


def build_directory(settings: Settings, db: Database) -> DirectoryProvider:
    provider = settings.directory.provider
    if provider == "ldap":
        from .ldap_provider import LdapDirectoryProvider

        return LdapDirectoryProvider()
    if provider == "winevent":
        from .winevent_provider import WinEventDirectoryProvider

        return WinEventDirectoryProvider(db)
    from .mock_provider import MockDirectoryProvider

    return MockDirectoryProvider()


__all__ = ["DirectoryProvider", "build_directory"]
