"""Follow Suricata's eve.json the way `tail -F` does (rotation-safe)."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable

log = logging.getLogger("sentinelnet.suricata")


def _open_for_follow(path: Path):
    """Open eve.json for byte-level tailing (binary).

    On Windows a plain open() handle blocks logrotate-style renames
    (WinError 32), so we share READ|WRITE|DELETE like `tail -F` does.
    """
    if os.name != "nt":
        return open(path, "rb")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    FILE_SHARE_ALL = 0x01 | 0x02 | 0x04          # read | write | delete
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                wintypes.HANDLE)
    k32.CreateFileW.restype = wintypes.HANDLE
    handle = k32.CreateFileW(str(path), GENERIC_READ, FILE_SHARE_ALL, None,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    invalid = ctypes.c_void_p(-1).value
    if handle is None or handle == invalid:
        raise OSError(ctypes.get_last_error(), f"cannot open {path} for tailing")
    fd = msvcrt.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
    return os.fdopen(fd, "rb")


class SuricataTailer:
    """Reads new JSON lines from eve.json, detecting rotation/truncation.

    Suricata runs on its own; this never launches it - it only tails the file.
    """

    def __init__(
        self,
        path: str | Path,
        on_event: Callable[[dict], None],
        stale_after_s: float = 120.0,
        start_at_end: bool = True,
        poll_s: float = 0.5,
    ):
        self.path = Path(path)
        self.on_event = on_event
        self.stale_after_s = stale_after_s
        self.start_at_end = start_at_end
        self.poll_s = poll_s
        # "start at end" applies only to pre-existing history on the first open;
        # after a rotation the new file is new data and is read from byte 0.
        self._existed_at_start = path is not None and Path(path).exists()
        self._seek_done = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_event_ts: float | None = None     # wall clock of last parsed event
        self.last_event_time: float | None = None   # event's own timestamp
        self.events = 0
        self.last_error: str | None = None
        self.running = False
        self.following = False          # True once the file is open and seeked

    # ---------------------------------------------------------------- control
    def start(self) -> None:
        self._thread = threading.Thread(target=self.run, name="suricata-tail", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------- run
    def run(self) -> None:
        self.running = True
        while not self._stop.is_set():
            try:
                self._follow()
            except Exception as e:
                self.last_error = f"eve.json tail error: {e}"
                log.exception("eve.json tail error")
                time.sleep(1.0)
        self.running = False

    def _follow(self) -> None:
        if not self.path.exists():
            self.last_error = f"eve.json not found: {self.path}"
            while not self._stop.is_set() and not self.path.exists():
                time.sleep(self.poll_s)
            if self._stop.is_set():
                return
        self.last_error = None
        try:
            f = _open_for_follow(self.path)
        except OSError as e:
            self.last_error = f"cannot open {self.path}: {e}"
            time.sleep(1.0)
            return

        with f:
            try:
                st = os.fstat(f.fileno())
                inode = st.st_ino
                if self.start_at_end and not self._seek_done:
                    if self._existed_at_start:
                        f.seek(0, os.SEEK_END)
                    self._seek_done = True
                self.following = True
                partial = b""
                while not self._stop.is_set():
                    chunk = f.read(65536)
                    if chunk:
                        data = partial + chunk
                        lines = data.split(b"\n")
                        partial = lines.pop()   # keep the possibly incomplete last line
                        for raw in lines:
                            self._handle(raw)
                        continue
                    # EOF: check for rotation / truncation
                    try:
                        st2 = os.stat(self.path)
                    except FileNotFoundError:
                        break
                    if st2.st_ino != inode or st2.st_size < f.tell():
                        log.info("eve.json rotated/truncated - reopening")
                        break
                    time.sleep(self.poll_s)
            except OSError as e:
                self.last_error = f"eve.json read error: {e}"
                time.sleep(1.0)

    def _handle(self, raw: bytes) -> None:
        raw = raw.strip()
        if not raw:
            return
        try:
            obj = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return  # skip non-JSON / partial lines
        if not isinstance(obj, dict) or "event_type" not in obj:
            return
        self.events += 1
        self.last_event_ts = time.time()
        ts = obj.get("timestamp")
        if isinstance(ts, str):
            try:
                # 2024-05-01T12:00:00.123456+0000
                from datetime import datetime

                self.last_event_time = datetime.fromisoformat(
                    ts.replace("Z", "+00:00")
                ).timestamp()
            except ValueError:
                self.last_event_time = self.last_event_ts
        else:
            self.last_event_time = self.last_event_ts
        try:
            self.on_event(obj)
        except Exception:
            log.exception("suricata event handler failed")

    # ------------------------------------------------------------- one shot
    def read_existing(self, limit: int = 100000) -> list[dict]:
        """Parse the whole file (used by tests and first-run backfill)."""
        out: list[dict] = []
        if not self.path.exists():
            return out
        try:
            with open(self.path, "rb") as f:
                for raw in f.read().split(b"\n")[:limit]:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if isinstance(obj, dict) and "event_type" in obj:
                        out.append(obj)
        except OSError as e:
            self.last_error = str(e)
        return out

    # --------------------------------------------------------------- health
    def status(self, mode: str) -> tuple[str, str]:
        if mode == "demo":
            return "ok", "demo mode: Suricata not used"
        if mode == "pcap":
            return "degraded", "pcap replay: Suricata not attached"
        if not self.path.exists():
            return "down", f"eve.json missing: {self.path}"
        if self.last_error:
            return "degraded", self.last_error
        # Liveness is based on the file's modification time rather than on
        # parsed events: Suricata only writes eve.json when something happens,
        # but a healthy daemon touches the file at least every stats interval.
        # Requiring a parsed event every stale_after_s falsely degraded healthy
        # but quiet sensors.
        age = None
        try:
            age = time.time() - self.path.stat().st_mtime
        except OSError:
            pass
        if age is not None and age > self.stale_after_s:
            return "degraded", f"eve.json idle for {int(age)}s (Suricata not writing)"
        if self.last_event_ts is None:
            return "ok", "following eve.json (waiting for first event)"
        return "ok", f"eve.json live ({self.events} events)"


def parse_alert(obj: dict) -> dict | None:
    """Map an eve.json alert event to our suricata_alerts row shape."""
    if obj.get("event_type") != "alert":
        return None
    a = obj.get("alert") or {}
    src = obj.get("src_ip") or (obj.get("src") or {}).get("ip")
    dst = obj.get("dest_ip") or (obj.get("dest") or {}).get("ip") or (obj.get("dst_ip"))
    ts = obj.get("timestamp")
    now = time.time()
    event_ts = now
    if isinstance(ts, str):
        try:
            from datetime import datetime

            event_ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            event_ts = now
    return {
        "ts": event_ts,
        "src_ip": src,
        "dst_ip": dst,
        "src_port": obj.get("src_port"),
        "dst_port": obj.get("dest_port") or obj.get("dst_port"),
        "signature": a.get("signature"),
        "severity": a.get("severity"),
        "category": a.get("category"),
    }
