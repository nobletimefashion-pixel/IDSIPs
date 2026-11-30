"""Explicit browser telemetry validation and short-lived extension pairing."""
from __future__ import annotations

import secrets
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit


class Pairing:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._code: str | None = None
        self._expires = 0.0
        self._token: str | None = None
        self.last_seen: float | None = None

    def create_code(self) -> tuple[str, int]:
        with self._lock:
            self._code = secrets.token_urlsafe(8)
            self._expires = time.time() + 300
            self._token = None
            self.last_seen = None
            return self._code, 300

    def pair(self, code: str) -> str | None:
        with self._lock:
            if not self._code or time.time() > self._expires or not secrets.compare_digest(code, self._code):
                return None
            self._code = None
            self._token = secrets.token_urlsafe(32)
            self.last_seen = time.time()
            return self._token

    def authorize(self, token: str) -> bool:
        with self._lock:
            if not self._token or time.time() - (self.last_seen or 0) > 30 or not secrets.compare_digest(token, self._token):
                self._token = None
                return False
            return True

    def heartbeat(self) -> None:
        with self._lock:
            self.last_seen = time.time()

    def authorize_heartbeat(self, token: str) -> bool:
        with self._lock:
            if not self._token or time.time() - (self.last_seen or 0) > 30 or not secrets.compare_digest(token, self._token):
                self._token = None
                return False
            self.last_seen = time.time()
            return True

    def is_paired(self) -> bool:
        with self._lock:
            return bool(self._token and time.time() - (self.last_seen or 0) <= 30)

    def disconnect(self) -> None:
        with self._lock:
            self._token = None
            self.last_seen = None

    def status(self) -> dict:
        connected = self.is_paired()
        return {"status": "connected" if connected else "disconnected",
                "last_message_utc": datetime.fromtimestamp(self.last_seen, timezone.utc).isoformat().replace("+00:00", "Z") if self.last_seen else None}


def normalize_event(body: object) -> dict | None:
    if not isinstance(body, dict) or body.get("schema_version") != 1:
        return None
    try:
        origin = body["top_level_origin"]
        parsed = urlsplit(origin)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
            return None
        domain = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if not domain or len(domain) > 253 or any(not label or len(label) > 63 for label in domain.split(".")):
            return None
        tab_ref = str(body["tab_ref"])
        if not tab_ref or len(tab_ref) > 64:
            return None
        flags = {key: body.get(key) is True for key in ("active_tab", "window_focused", "document_visible")}
        active = all(flags.values())
        media = body.get("media") if isinstance(body.get("media"), dict) else {}
        state = media.get("state") if media.get("state") in ("playing", "paused", "waiting", "stalled", "ended", "none", "unavailable") else "unavailable"
        provider = media.get("provider_domain")
        if provider:
            provider = str(provider).encode("idna").decode("ascii").lower().rstrip(".")
            if len(provider) > 253 or any(not label or len(label) > 63 for label in provider.split(".")):
                provider = None
        measured = max(0.0, min(float(media.get("measured_active_playback_seconds", 0)), 86400.0))
    except (KeyError, TypeError, ValueError, UnicodeError):
        return None
    if not active:
        state, measured = "unavailable", 0.0
    elif state == "playing" and measured < 10:
        state = "none"
    return {"ts": time.time(), "browser": str(body.get("browser", "unknown"))[:32],
            "tab_ref": tab_ref, "top_level_domain": domain, **flags,
            "active": active, "media_state": state, "provider_domain": provider,
            "embedded": bool(media.get("is_embedded", False)),
            "playback_seconds": measured if active and state == "playing" else 0.0,
            "active_seconds": 0.0}
