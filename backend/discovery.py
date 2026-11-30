"""Cross-OS discovery of the external tools SentinelNet depends on.

tshark / dumpcap / suricata live in different places on Windows and the
various Linux distros, and none of them are guaranteed to be on PATH
(Windows installs Wireshark under %ProgramFiles%\\Wireshark which is
commonly *not* on PATH). Every lookup here is best-effort and returns
``None`` instead of raising, so callers can produce an honest
"not found - do X" message rather than a traceback.

All paths are resolved with stdlib only (os/shutil/pathlib); nothing here
touches a network or a firewall.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# ------------------------------------------------------------------- helpers
def _program_files() -> list[Path]:
    dirs: list[Path] = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        val = os.environ.get(var)
        if val:
            dirs.append(Path(val))
    if not dirs:
        dirs.append(Path(r"C:\Program Files"))
    return dirs


def _candidate_dirs() -> list[Path]:
    """Directories worth scanning for tools, in preference order."""
    out: list[Path] = []
    if os.name == "nt":
        for pf in _program_files():
            out += [
                pf / "Wireshark",
                pf / "Suricata",
                pf / "Npcap",
            ]
        # localappdata installs (per-user Suricata/Wireshark builds)
        lad = os.environ.get("LOCALAPPDATA")
        if lad:
            out.append(Path(lad) / "Programs")
    else:
        out += [
            Path("/usr/bin"),
            Path("/usr/local/bin"),
            Path("/opt"),
            Path("/snap/bin"),
            Path("/usr/sbin"),
        ]
    return out


def find_tool(configured: str | None, name: str,
              extra_candidates: list[Path] | None = None) -> Path | None:
    """Resolve a tool: explicit path > PATH > standard install dirs.

    ``configured`` is the value from config.yaml (may be a bare name like
    'tshark' or an absolute path). Returns the resolved Path or None.
    """
    if configured:
        p = Path(configured)
        if p.is_absolute() or (os.name == "nt" and re.match(r"^[A-Za-z]:[\\/]", configured)):
            return p if p.exists() else None
        found = shutil.which(configured)
        if found:
            return Path(found)
        if configured in (name, f"{name}.exe"):
            # bare name that is not on PATH - fall through to std dirs
            pass
        else:
            # configured as a relative/odd name: trust it only if findable
            return None
    found = shutil.which(name) or shutil.which(f"{name}.exe")
    if found:
        return Path(found)
    for d in _candidate_dirs():
        for cand in (d / name, d / f"{name}.exe"):
            if cand.exists():
                return cand
    for cand in extra_candidates or []:
        if cand.exists():
            return cand
    return None


def find_tshark(configured: str | None) -> Path | None:
    return find_tool(configured, "tshark")


def find_dumpcap(configured: str | None = None) -> Path | None:
    return find_tool(configured, "dumpcap")


def find_suricata(configured: str | None = None) -> Path | None:
    return find_tool(configured, "suricata")


def eve_readability(eve_path: Path) -> tuple[bool, str]:
    """(readable, reason) for an eve.json a backend user must be able to tail."""
    if not eve_path.exists():
        return False, f"eve.json missing: {eve_path}"
    if not os.access(eve_path, os.R_OK):
        try:
            st = eve_path.stat()
            import stat as _stat
            mode = _stat.filemode(st.st_mode)
            owner = st.st_uid
            reason = (
                f"eve.json not readable by this user (mode {mode}, uid {owner}): "
                f"{eve_path} - grant read permission "
                "(e.g. sudo usermod -aG suricata $USER, or chmod o+r on the file/dirs)"
            )
        except OSError:
            reason = f"eve.json not readable: {eve_path}"
        return False, reason
    if not eve_path.parent.is_dir():
        return False, f"eve.json parent is not a directory: {eve_path.parent}"
    return True, f"eve.json readable: {eve_path}"


# ------------------------------------------------------------------- probes
_CAPTURE_RE = re.compile(r"^\s*(\d+)\.\s+(.+)$")
_FIELD_CACHE: dict[str, set[str] | None] = {}


def tshark_field_support(tshark: str | Path, timeout: float = 15.0) -> set[str] | None:
    """Set of field names this tshark binary knows (None when the probe fails).

    Wireshark renamed fields between major versions (e.g. ``dns.qname`` ->
    ``dns.qry.name`` in 4.2), and a single unknown name in ``-T fields`` makes
    tshark exit 1 and capture NOTHING - so the capture sensor picks its field
    list from here. Uses ``tshark -G fields`` (offline, fast) and caches per
    resolved binary path.
    """
    key = str(tshark)
    if key in _FIELD_CACHE:
        return _FIELD_CACHE[key]
    fields: set[str] | None = None
    try:
        p = subprocess.run([str(tshark), "-G", "fields"],
                           capture_output=True, text=True, timeout=timeout)
        if p.returncode == 0:
            fields = set()
            for line in p.stdout.splitlines():
                if line.startswith("F\t"):
                    parts = line.split("\t")
                    if len(parts) >= 3 and parts[2].strip():
                        fields.add(parts[2].strip())
    except (OSError, subprocess.TimeoutExpired):
        fields = None
    _FIELD_CACHE[key] = fields
    return fields


def probe_interfaces(tshark: str | Path, timeout: float = 20.0) -> tuple[bool, str, list[str]]:
    """Run `tshark -D`. Returns (ok, reason, [interface names]).

    On failure the reason is operator-facing: missing binary, or the
    classic dumpcap permission error with the exact fix per OS.
    """
    ok, reason, details = _list_interfaces(tshark, timeout=timeout)
    return ok, reason, [name for name, _ in details]


def _list_interfaces(tshark: str | Path, timeout: float = 20.0) -> tuple[bool, str, list[tuple[str, str]]]:
    """Run `tshark -D` once. Returns (ok, reason, [(name, description), ...]).

    ``name`` is the device name (first token; on Windows ``\\Device\\NPF_{GUID}``),
    ``description`` the remaining human text (adapter friendly name on
    Windows). Single source of truth for both ``probe_interfaces`` (names)
    and ``probe_interface_details`` (names + descriptions, needed for
    hotspot adapter detection).
    """
    exe = str(tshark)
    if not os.path.exists(exe) and shutil.which(exe) is None:
        return False, f"tshark not found: {exe}", []
    try:
        proc = subprocess.run(
            [exe, "-D"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except FileNotFoundError:
        return False, f"tshark not found: {exe}", []
    except subprocess.TimeoutExpired:
        return False, f"tshark -D timed out after {int(timeout)}s", []
    except OSError as e:
        return False, f"cannot run tshark -D: {e}", []

    out = (proc.stdout or "") + (proc.stderr or "")
    low = out.lower()
    tail = " ".join(out.strip().split())[:160]

    # If dumpcap cannot run, tshark exits 0 but lists only *remote device
    # types* (ciscodump, sshdump, ...) - those are not capture interfaces.
    # The probe must report the exact permission fix, never fake success.
    if _permission_denied(low):
        fix = capture_permission_fix()
        return False, f"tshark cannot capture - {fix} ({tail or 'no output'})", []

    details: list[tuple[str, str]] = []
    for line in out.splitlines():
        m = _CAPTURE_RE.match(line)
        if not m:
            continue
        # "N. <name> <description>" - the device name is the first token
        # (interface names never contain spaces; on Windows it is
        # \Device\NPF_{GUID}); the rest is human text.
        parts = m.group(2).strip().split(None, 1)
        name = parts[0]
        desc = parts[1].strip() if len(parts) > 1 else ""
        if name:
            details.append((name, desc))
    if details:
        return True, "ok", details

    if proc.returncode != 0:
        return False, f"tshark -D exited {proc.returncode}: {tail or 'no output'}", []
    return False, "tshark -D listed no interfaces", []


def _permission_denied(text: str) -> bool:
    """True when tshark/dumpcap output reports a capture-permission failure."""
    low = text.lower()
    return ("permission denied" in low or "not allowed" in low
            or "cap_net_raw" in low or "couldn't run dumpcap" in low
            or "unable to run dumpcap" in low)


def capture_permission_fix() -> str:
    """Operator-facing fix for a dumpcap permission failure (per OS)."""
    if os.name == "nt":
        return ("install Npcap (or reinstall Wireshark with Npcap support) and "
                "run from an elevated shell")
    return ("add the user to the wireshark group: "
            "sudo usermod -aG wireshark $USER  (then log out and back in)")


# Device types tshark lists when dumpcap is unavailable - not real interfaces.
REMOTE_DEVICE_TYPES = frozenset({
    "ciscodump", "dpauxmon", "randpkt", "sshdump", "udpdump", "wifidump",
})

# ---------------------------------------------------------------- hotspot APs
# The "admin PC hosts the hotspot" topology: the admin PC runs a Wi-Fi AP
# (Windows Mobile Hotspot / ICS, Linux hostapd/NetworkManager AP mode) and is
# the client's gateway - so the capture interface that matters is the
# virtual AP adapter, NOT the WAN adapter that has the internet.
#
# Windows Mobile Hotspot / ICS create virtual adapters whose `tshark -D`
# friendly name contains one of these (the NPF device itself is a GUID, so
# the name/description is the only signal):
_WINDOWS_HOTSPOT_MARKERS = (
    "mobile hotspot",          # "Mobile Hotspot"
    "wi-fi direct",            # "Wi-Fi Direct Virtual" AP adapter
    "local area connection*",  # ICS virtual adapter (e.g. * 3)
    "hotspot",
)
# Linux AP interfaces: unambiguous names (hostapd/OpenWrt/NM naming), or a
# plain wlan* whose description names the AP mode. A plain wlan* with no
# description is NOT assumed to be an AP - it may be the PC's own Wi-Fi
# client connection, and capturing that would see upstream, not clients.
_LINUX_AP_NAME_RE = re.compile(r"^(ap\d+\w*|hostapd\w*|wlan\w*ap\w*|wl\w*ap\w*)$")
_LINUX_AP_MARKERS = ("access point", "ap mode", "softap", "hotspot", "ap interface")


def _detect_platform() -> str:
    """Same rule as settings.detect_platform (kept local so this low-level
    module has no dependency on the pydantic config layer)."""
    return "windows" if sys.platform.startswith("win") else "linux"


def is_hotspot_interface(name: str, description: str = "",
                         platform: str | None = None) -> bool:
    """Heuristic: does this `tshark -D` entry look like the admin PC's own
    hotspot/AP adapter (the inline interface carrying client traffic)?

    ``platform`` is "windows" | "linux"; defaults to the running OS. The
    classification is best-effort - `auto` selection only ever *prefers* a
    hotspot adapter, and the chosen interface is always shown in
    /api/topology and health so an explicit `capture.interface` overrides it.
    """
    plat = (platform or _detect_platform()).lower()
    low_name = name.lower()
    low_desc = (description or "").lower()
    if plat == "windows":
        # NPF device names are GUIDs - the friendly name is the signal
        return any(m in low_name or m in low_desc
                   for m in _WINDOWS_HOTSPOT_MARKERS)
    if _LINUX_AP_NAME_RE.match(low_name):
        return True
    return any(m in low_desc for m in _LINUX_AP_MARKERS)


def probe_interface_details(
    tshark: str | Path, timeout: float = 20.0,
) -> tuple[bool, str, list[tuple[str, str]]]:
    """Run `tshark -D`. Returns (ok, reason, [(name, description), ...]).

    Same honest failure behaviour as ``probe_interfaces``; the extra
    description text is what hotspot adapter detection needs (on Windows the
    NPF device name is a GUID, so only the description identifies the
    adapter type).
    """
    return _list_interfaces(tshark, timeout=timeout)


def _windows_active_hotspot_names() -> set[str]:
    """NetConnectionIDs of Up Wi-Fi Direct / virtual adapters on Windows.

    Used to disambiguate several stale ``Local Area Connection*`` virtual
    adapters when more than one looks like a hotspot. Returns an empty set on
    any failure so callers can fall back to their existing heuristic.
    """
    names: set[str] = set()
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and "
             "($_.InterfaceDescription -match 'Wi-Fi Direct' -or "
             "$_.InterfaceDescription -match 'Virtual') } | "
             "Select-Object -ExpandProperty Name"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return names
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if line:
            names.add(line)
    return names


def auto_interface(tshark: str | Path) -> tuple[str | None, str]:
    """Pick a sane default capture interface for `interface: auto`.

    Preference:
      1. a virtual hotspot/AP adapter (Windows Mobile Hotspot / ICS virtual
         NIC, Linux hostapd/NetworkManager AP interface) - in the
         "admin PC hosts the hotspot" topology this is the inline interface
         carrying all client traffic, so it beats the WAN adapter;
      2. the first other concrete NIC (beats the "any" catch-all);
      3. "any";
      4. loopback (last resort so `--live` on a bare machine still works).
    Remote device types (listed when dumpcap is missing) are never chosen.
    Returns (name or None, reason).
    """
    ok, reason, details = probe_interface_details(tshark)
    if not ok:
        return None, reason
    real = [(n, d) for n, d in details if n.lower() not in REMOTE_DEVICE_TYPES]

    def _loopback(n: str) -> bool:
        return "loopback" in n.lower() or n.lower() == "lo"

    # 1. hotspot/AP adapter - the inline gateway interface for client traffic
    hotspot_candidates = [
        (n, d) for n, d in real
        if not _loopback(n) and n.lower() != "any"
        and is_hotspot_interface(n, d)
    ]
    # On Windows there can be several stale "Local Area Connection*" virtual
    # adapters left over from old ICS sessions, only one of which is the active
    # Wi-Fi Direct hotspot. When more than one candidate is present, prefer the
    # adapter that Windows reports as Up with a Wi-Fi Direct/Virtual
    # description so we don't capture on a dead virtual NIC.
    if len(hotspot_candidates) > 1 and os.name == "nt":
        preferred = _windows_active_hotspot_names()
        if preferred:
            preferred_norm = {p.strip().strip("()").strip() for p in preferred}
            filtered = [
                c for c in hotspot_candidates
                if c[1].strip().strip("()").strip() in preferred_norm
            ]
            if filtered:
                hotspot_candidates = filtered
    for name, desc in hotspot_candidates:
        return name, (f"auto-selected hotspot/AP interface '{name}' "
                      f"({desc or 'virtual AP adapter'}) - client traffic "
                      f"routes through it; set capture.interface explicitly "
                      f"to capture a different NIC")
    names = [n for n, _ in real]
    # 2. a concrete NIC over the "any" catch-all
    for name in names:
        if not _loopback(name) and name.lower() != "any":
            return name, f"auto-selected interface '{name}' (from {len(names)} listed)"
    # 3. any, 4. loopback (unchanged fallbacks)
    for name in names:
        if not _loopback(name):
            return name, f"auto-selected '{name}' (no concrete NIC listed)"
    if names:
        return names[0], f"auto-selected '{names[0]}' (loopback only - last resort)"
    return None, f"tshark -D listed no real capture interfaces ({', '.join(names) or 'empty list'})"


def is_headless() -> bool:
    """True when no GUI/display is available (native window must fall back)."""
    if os.name == "nt":
        return False  # a console session still has a window manager
    if sys.platform == "darwin":
        return False
    return not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
