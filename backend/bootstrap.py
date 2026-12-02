"""Setup engine for the bootstrapper: preflight -> config -> deps -> assets ->
sensors -> database -> model.

UI-agnostic: every step emits JSON-style events through a callback, so the
tkinter splash (bootstrap.py) and a plain console runner share one code path.
Heavy work (pip install, downloads) must only happen here, never in the UI
thread.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

log = logging.getLogger("sentinelnet.bootstrap")

if getattr(sys, "frozen", False):
    BASE = Path(sys.executable).resolve().parent
else:
    BASE = Path(__file__).resolve().parent.parent

# requirement name (pip) -> import name (what we probe with find_spec)
IMPORT_NAMES = {
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "pydantic": "pydantic",
    "PyYAML": "yaml",
    "joblib": "joblib",
    "scikit-learn": "sklearn",
    "pandas": "pandas",
    "numpy": "numpy",
    "ldap3": "ldap3",
    "pytest": "pytest",
    "httpx": "httpx",
    "pywebview": "webview",
}


class SetupCancelled(Exception):
    pass


class SetupFailure(Exception):
    pass


# --------------------------------------------------------------------- events
def ev_phase(phase: str, status: str, detail: str = "") -> dict:
    return {"type": "phase", "phase": phase, "status": status, "detail": detail}


def ev_progress(overall: float, phase: str, frac: float, message: str = "",
                eta: float | None = None) -> dict:
    return {"type": "progress", "overall": overall, "phase": phase,
            "frac": frac, "message": message, "eta": eta}


def ev_log(msg: str, level: str = "info") -> dict:
    return {"type": "log", "msg": msg, "level": level}


# --------------------------------------------------------------------- phases
@dataclass
class Phase:
    key: str
    title: str
    weight: float
    fn: Callable[["SetupContext"], str]   # returns detail, may raise SetupFailure


@dataclass
class SetupContext:
    config_path: Path
    emit: Callable[[dict], None]
    cancel: threading.Event
    auto_install_deps: bool = True
    auto_install_tools: bool = True
    settings: object = None
    base: Path = BASE
    overall_offset: float = 0.0
    overall_span: float = 0.0
    # fast-path / observability
    force: bool = False
    skip_checks: bool = False
    state_path: Path | None = None
    log_path: Path | None = None
    t0: float = 0.0
    _log_lines: list[str] = field(default_factory=list)

    # ------------------------------------------------------------ helpers
    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise SetupCancelled()

    def progress(self, frac: float, message: str = "") -> None:
        frac = max(0.0, min(1.0, frac))
        overall = self.overall_offset + self.overall_span * frac
        self.emit(ev_progress(overall, self._phase_key, frac, message,
                              self._eta(overall)))

    def _eta(self, overall: float) -> float | None:
        """Rough seconds remaining, based on elapsed time and overall progress."""
        if not self.t0 or overall <= 0.01:
            return None
        elapsed = time.time() - self.t0
        if elapsed <= 0:
            return None
        return max(0.0, round(elapsed / overall * (1.0 - overall), 1))

    def log(self, msg: str, level: str = "info") -> None:
        if level in ("warn", "error"):
            self._phase_warned = True
        line = f"{time.strftime('%H:%M:%S')} {level.upper():5s} {msg}"
        self._log_lines.append(line)
        self._persist_log()
        self.emit(ev_log(msg, level))

    def _persist_log(self) -> None:
        if not self.log_path:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self.log_path.write_text("\n".join(self._log_lines) + "\n",
                                     encoding="utf-8")
        except OSError:
            pass

    def warn(self, msg: str) -> None:
        """Record a non-fatal issue: phase finishes as 'warn', run still ok."""
        self.log(msg, "warn")

    _phase_key: str = "setup"
    _phase_warned: bool = False


# --------------------------------------------------------------- requirements
def parse_requirements(text: str) -> list[tuple[str, str]]:
    """Return [(pip name, import name), ...] from a requirements.txt body."""
    out: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()          # drop environment markers
        name = re.split(r"[<>=!\[~]", line, maxsplit=1)[0].strip()
        if not name:
            continue
        import_name = IMPORT_NAMES.get(name, name.replace("-", "_"))
        out.append((name, import_name))
    return out


def missing_dependencies(reqs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Probe every requirement, in parallel (find_spec is I/O bound)."""
    if not reqs:
        return []

    def _found(item: tuple[str, str]) -> tuple[tuple[str, str], bool]:
        _, import_name = item
        try:
            return item, importlib.util.find_spec(import_name) is not None
        except (ImportError, ValueError):
            return item, False

    with ThreadPoolExecutor(max_workers=min(8, len(reqs))) as ex:
        results = list(ex.map(_found, reqs))
    return [item for item, ok in results if not ok]


# ---------------------------------------------------------------- downloads
def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(url: str, dest: Path, ctx: SetupContext,
                  frac_start: float, frac_span: float,
                  retries: int = 3) -> None:
    """Stream url -> dest (atomic .part rename), reporting progress.

    Resumes a partial ``.part`` with a Range request and retries transient
    failures with backoff, so a flaky mirror cannot abort the whole setup.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    last_err: Exception | None = None

    for attempt in range(1, retries + 1):
        ctx.check_cancel()
        offset = tmp.stat().st_size if tmp.exists() else 0
        headers = {"User-Agent": "SentinelNet-Bootstrapper/1.0"}
        if offset:
            headers["Range"] = f"bytes={offset}-"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp, \
                    open(tmp, "ab" if offset else "wb") as out:
                total = int(resp.headers.get("Content-Length") or 0) + offset
                done = offset
                while True:
                    ctx.check_cancel()
                    chunk = resp.read(1 << 16)
                    if not chunk:
                        break
                    out.write(chunk)
                    done += len(chunk)
                    if total:
                        ctx.progress(frac_start + frac_span * (done / total),
                                     f"downloading {dest.name} "
                                     f"({done // 1024} KiB)")
            os.replace(tmp, dest)
            return
        except SetupCancelled:
            tmp.unlink(missing_ok=True)
            raise
        except Exception as e:                      # retry with backoff
            last_err = e
            log.warning("download attempt %d/%d failed for %s: %s",
                        attempt, retries, url, e)
            if attempt < retries:
                time.sleep(min(2.0 ** attempt, 8.0))

    tmp.unlink(missing_ok=True)
    raise SetupFailure(f"download failed for {url} after {retries} attempts: "
                       f"{last_err}")


def extract_archive(archive: Path, target: Path) -> int:
    """Extract zip/tar into target with a path-traversal guard. Returns file count."""
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    root_s = str(root).rstrip("\\/") + os.sep

    def _inside(p: Path) -> bool:
        s = str(p)
        return s == str(root) or s.startswith(root_s)

    n = 0
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for name in zf.namelist():
                if not _inside((target / name).resolve()):
                    raise SetupFailure(f"archive entry escapes target dir: {name}")
            zf.extractall(target)
            n = len(zf.namelist())
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as tf:
            try:
                tf.extractall(target, filter="data")
            except TypeError:                       # pragma: no cover - py<3.12
                for m in tf.getmembers():
                    if not _inside((target / m.name).resolve()):
                        raise SetupFailure(f"archive entry escapes target dir: {m.name}")
                tf.extractall(target)
            n = len(tf.getmembers())
    else:
        raise SetupFailure(f"{archive.name} is not a zip/tar archive")
    return n


# ----------------------------------------------------------- external tools
# Pinned official installers (Oct 2026); overridable via
# bootstrap.wireshark_url / bootstrap.suricata_url / bootstrap.rules_url.
DEFAULT_WIRESHARK_URL = (
    "https://2.na.dl.wireshark.org/win64/Wireshark-4.6.9-x64.exe")
DEFAULT_SURICATA_URL = (
    "https://www.openinfosecfoundation.org/download/windows/"
    "Suricata-8.0.7-1-64bit.msi")
DEFAULT_RULES_URL = (
    "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz")

WINDOWS_WIRESHARK_DIR = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark"
WINDOWS_SURICATA_DIR = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Suricata"


def find_tool(configured: str) -> Path | None:
    """Resolve tshark from an absolute path, PATH, or the standard install dirs.

    On Windows, Wireshark/tshark are installed under %ProgramFiles%\\Wireshark
    but that directory is not always on PATH, so a bare 'tshark' lookup fails
    even after a successful install. See backend.discovery for the candidate
    list (kept import-light here so tests can monkeypatch this one name).
    """
    from . import discovery

    if not configured:
        return None
    return discovery.find_tool(configured, "tshark")


def find_suricata() -> Path | None:
    from . import discovery

    return discovery.find_suricata(None)


def run_hidden(cmd: list[str], timeout: float = 60.0,
               cancel: threading.Event | None = None) -> tuple[int, str]:
    """Run a command without a console window (Windows), honouring cancel.

    Returns (exit_code, combined_output). Raises SetupCancelled on abort.
    A reader thread keeps the deadline honest even when the child is silent.
    """
    kwargs: dict = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT,
                    "text": True, "encoding": "utf-8", "errors": "replace"}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError as e:
        return 127, str(e)
    chunks: list[str] = []

    def _drain() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            chunks.append(line)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    deadline = time.time() + timeout
    while proc.poll() is None:
        if cancel is not None and cancel.is_set():
            proc.terminate()
            raise SetupCancelled()
        if time.time() > deadline:
            proc.kill()
            return -1, f"timeout after {int(timeout)}s: " + "".join(chunks[-20:])
        time.sleep(0.1)
    reader.join(timeout=2.0)
    return proc.returncode, "".join(chunks)


def sudo_noninteractive() -> bool:
    """True when `sudo -n` works (passwordless). We never prompt."""
    if os.name == "nt" or shutil.which("sudo") is None:
        return False
    try:
        rc = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=10).returncode
    except (OSError, subprocess.TimeoutExpired):
        return False
    return rc == 0


def _install_linux_pkg(ctx: SetupContext, packages: list[str],
                       extra_env: dict | None = None) -> bool:
    """Best-effort non-interactive install via apt/dnf/pacman. True on success."""
    if not sudo_noninteractive():
        ctx.warn("passwordless sudo unavailable - install manually: "
                 + " ".join(packages))
        return False
    if shutil.which("apt-get"):
        cmd = ["sudo", "-n", "apt-get", "install", "-y", *packages]
    elif shutil.which("dnf"):
        cmd = ["sudo", "-n", "dnf", "install", "-y", *packages]
    elif shutil.which("pacman"):
        cmd = ["sudo", "-n", "pacman", "-S", "--noconfirm", *packages]
    else:
        ctx.warn("no supported package manager (apt/dnf/pacman) found")
        return False
    if extra_env:
        cmd = ["sudo", "-n", "env", *[f"{k}={v}" for k, v in extra_env.items()]] + cmd[2:]
    ctx.log(f"running: {' '.join(cmd)}", "warn")
    rc, out = run_hidden(cmd, timeout=900.0, cancel=ctx.cancel)
    tail = "\n".join(out.strip().splitlines()[-4:])
    if rc != 0:
        ctx.warn(f"package install failed (exit {rc}): {tail}")
        return False
    ctx.log(f"installed: {' '.join(packages)}")
    return True


def install_tshark(ctx: SetupContext) -> bool:
    """Install tshark/Wireshark. Windows: official NSIS installer, silent.
    Linux: distro package. Never prompts; failures degrade to warnings."""
    boot = ctx.settings.bootstrap
    if os.name == "nt":
        url = boot.wireshark_url or DEFAULT_WIRESHARK_URL
        dest = ctx.settings.resolve("data/downloads") / Path(url).name
        ctx.log(f"downloading Wireshark installer -> {dest.name}")
        download_file(url, dest, ctx, 0.10, 0.18)
        ctx.progress(0.30, "installing wireshark (silent)")
        ctx.log("running Wireshark installer /S (Npcap included)", "warn")
        # NSIS: /S = silent, /D= must be last and must NOT be quoted.
        rc, out = run_hidden(
            [str(dest), "/S", f"/D={WINDOWS_WIRESHARK_DIR}"],
            timeout=1800.0, cancel=ctx.cancel)
        if rc != 0:
            ctx.warn(f"Wireshark installer exit {rc}: "
                     f"{' '.join(out.strip().splitlines()[-3:])}")
            return False
        tshark = WINDOWS_WIRESHARK_DIR / "tshark.exe"
        if not tshark.exists():
            ctx.warn(f"installer finished but {tshark} missing")
            return False
        ctx.log(f"Wireshark installed: {tshark}")
        return True
    ok = _install_linux_pkg(ctx, ["tshark"],
                            extra_env={"DEBIAN_FRONTEND": "noninteractive"}
                            if shutil.which("apt-get") else None)
    if ok and find_tool(ctx.settings.capture.tshark_path) is None \
            and shutil.which("tshark"):
        ctx.log("note: tshark now on PATH; capture.tshark_path still points "
                f"at '{ctx.settings.capture.tshark_path}'", "warn")
    return ok


def install_suricata(ctx: SetupContext) -> bool:
    """Install Suricata. Windows: official MSI, silent. Linux: distro package
    (Arch: not in official repos -> exact AUR command, no install)."""
    boot = ctx.settings.bootstrap
    if os.name == "nt":
        url = boot.suricata_url or DEFAULT_SURICATA_URL
        dest = ctx.settings.resolve("data/downloads") / Path(url).name
        ctx.log(f"downloading Suricata MSI -> {dest.name}")
        download_file(url, dest, ctx, 0.42, 0.14)
        ctx.progress(0.58, "installing suricata (msi)")
        ctx.log("running msiexec /qn (no UI, no reboot)", "warn")
        rc, out = run_hidden(
            ["msiexec", "/i", str(dest), "/qn", "/norestart"],
            timeout=1800.0, cancel=ctx.cancel)
        if rc not in (0, 3010):            # 3010 = success, reboot pending
            ctx.warn(f"Suricata MSI exit {rc}: "
                     f"{' '.join(out.strip().splitlines()[-3:])}")
            return False
        exe = WINDOWS_SURICATA_DIR / "suricata.exe"
        if not exe.exists():
            ctx.warn(f"MSI finished but {exe} missing")
            return False
        ctx.log(f"Suricata installed: {exe}")
        return True
    if shutil.which("pacman"):
        ctx.warn("Suricata is not in the Arch official repos - install with: "
                 "paru -S suricata   (or your preferred AUR helper)")
        return False
    return _install_linux_pkg(ctx, ["suricata"])


def ensure_rules(ctx: SetupContext, frac_start: float, frac_span: float) -> Path | None:
    """Download + extract ET Open rules into data/suricata/rules (cached).
    Returns the rules dir, or None if fetching failed."""
    boot = ctx.settings.bootstrap
    rules_dir = ctx.settings.resolve("data/suricata/rules")
    existing = list(rules_dir.glob("*.rules")) if rules_dir.is_dir() else []
    if existing:
        ctx.log(f"suricata rules cached: {len(existing)} file(s) in {rules_dir}")
        return rules_dir
    url = boot.rules_url or DEFAULT_RULES_URL
    dest = ctx.settings.resolve("data/downloads") / Path(url).name
    try:
        ctx.log(f"downloading ET Open rules -> {dest.name}")
        download_file(url, dest, ctx, frac_start, frac_span * 0.7)
        ctx.progress(frac_start + frac_span * 0.8, "extracting rules")
        extract_archive(dest, rules_dir)
    except SetupCancelled:
        raise
    except SetupFailure as e:
        ctx.warn(f"rules fetch failed: {e} - Suricata will run without "
                 "detection rules until provided")
        return None
    count = len(list(rules_dir.glob("*.rules")))
    if not count:
        ctx.warn(f"no .rules files inside {dest.name}")
        return None
    ctx.log(f"suricata rules ready: {count} file(s) in {rules_dir}")
    return rules_dir


def patch_suricata_config(text: str, *, log_dir: str, rule_path: str | None = None,
                          rule_files: list[str] | None = None,
                          classification: str | None = None,
                          reference: str | None = None,
                          iface: str | None = None) -> str:
    """Rewrite machine-specific keys in a Suricata YAML (comment-preserving).

    - default-log-dir -> this machine's data/suricata
    - default-rule-path / rule-files -> only when rule_files is given (else the
      Suricata install's own rules dir keeps working)
    - classification-file / reference-config-file -> install-dir copies if given
    - af-packet / pcap capture interface -> configured capture interface
    """
    def _sub(pat: str, repl: str, s: str, count: int = 0) -> str:
        return re.sub(pat, lambda _m: repl, s, count=count, flags=re.MULTILINE)

    text = _sub(r"^default-log-dir:.*$", f"default-log-dir: {log_dir}", text, 1)
    if rule_path:
        text = _sub(r"^default-rule-path:.*$", f"default-rule-path: {rule_path}", text, 1)
    if classification:
        text = _sub(r"^classification-file:.*$",
                    f"classification-file: {classification}", text, 1)
    if reference:
        text = _sub(r"^reference-config-file:.*$",
                    f"reference-config-file: {reference}", text, 1)
    if rule_files is not None:
        block = "rule-files:\n" + "".join(f" - {name}\n" for name in rule_files)
        text = re.sub(r"^rule-files:\n(?:[ \t]+- .*\n?)*", block, text,
                      count=1, flags=re.MULTILINE)
    if iface:
        text = re.sub(r"(?m)^(af-packet:\n[ \t]+- interface: ).*$",
                      lambda m: f"{m.group(1)}{iface}", text, count=1)
        text = re.sub(r"(?m)^(pcap:\n[ \t]+- interface: ).*$",
                      lambda m: f"{m.group(1)}{iface}", text, count=1)
    return text


def probe_interfaces(tshark: Path) -> list[str] | None:
    """`tshark -D` -> interface names, or None if the probe failed.

    The device name is the first token of each "N. name description" line -
    interface names never contain spaces (Windows: \\Device\\NPF_{GUID}).
    """
    rc, out = run_hidden([str(tshark), "-D"], timeout=20.0)
    low = out.lower()
    if "permission denied" in low or "not allowed" in low \
            or "couldn't run dumpcap" in low:
        return None
    names: list[str] = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+\.\s+(.+)$", line)
        if m:
            token = m.group(1).strip().split()[0]
            if token:
                names.append(token)
    return names or None


# -------------------------------------------------------------------- phases
def _probe_native_imports() -> list[str]:
    """Import the native libraries that most often break at startup.

    Returns a list of "module: error" strings (empty when all import cleanly).
    Catching this here turns a confusing traceback into an actionable message.
    """
    problems: list[str] = []
    for mod in ("numpy", "sklearn"):
        try:
            __import__(mod)
        except Exception as e:                       # noqa: BLE001
            problems.append(f"{mod}: {e}")
    return problems


def phase_preflight(ctx: SetupContext) -> str:
    ctx.progress(0.1, "python version")
    if sys.version_info < (3, 10):
        raise SetupFailure(f"python 3.10+ required, found {platform.python_version()}")
    ctx.log(f"python {platform.python_version()} on {platform.system()} "
            f"({platform.machine()})")

    ctx.progress(0.4, "directories")
    for d in ("data", "models", "static"):
        p = ctx.base / d
        p.mkdir(parents=True, exist_ok=True)
        try:
            probe = p / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except OSError as e:
            raise SetupFailure(f"directory not writable: {p} ({e})")
    ctx.log("workspace directories present and writable")

    venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if not venv:
        ctx.log("running outside a virtualenv - use .venv for reproducible "
                "dependencies", "info")

    ctx.progress(0.6, "native libraries")
    if ctx.skip_checks:
        ctx.log("preflight probes skipped (--skip-checks)", "info")
    else:
        problems = _probe_native_imports()
        if problems:
            ctx.warn("native import failed (" + "; ".join(problems) + ") - run the "
                     "app with the virtualenv interpreter (.venv/bin/python on "
                     "Linux, .venv\\Scripts\\python on Windows), not the system one")
        else:
            ctx.log("numpy/scikit-learn import ok")

    ctx.progress(0.8, "capture permissions")
    from . import discovery
    tshark = None
    if not ctx.skip_checks and not getattr(sys, "frozen", False):
        tshark = discovery.find_tshark("tshark")
    if tshark:
        ok, reason, _ifaces = discovery.probe_interfaces(tshark)
        if not ok and "cannot capture" in reason:
            # surfaced here as an FYI; phase_sensors raises it as a warning
            ctx.log(reason, "info")
        elif ok:
            ctx.log("capture interfaces available")
    else:
        ctx.log("tshark not found yet - the sensors phase will handle it", "info")

    ctx.progress(1.0, "ready")
    return f"python {platform.python_version()}"


def phase_config(ctx: SetupContext) -> str:
    from .settings import Settings

    ctx.progress(0.3, f"loading {ctx.config_path.name}")
    if not ctx.config_path.exists():
        raise SetupFailure(f"config not found: {ctx.config_path}")
    try:
        ctx.settings = Settings.load(ctx.config_path)
    except (ValueError, OSError) as e:
        raise SetupFailure(f"config invalid: {e}") from e
    s = ctx.settings
    ctx.progress(0.7, "validated")
    ctx.log(f"config loaded: platform={s.platform} server={s.server.host}:{s.server.port}")
    if not s.response.dry_run:
        ctx.log(f"response adapter is LIVE ({s.response.adapter}) - hosts can actually "
                "be isolated", "warn")
    else:
        ctx.log(f"response adapter: {s.response.adapter} (dry-run, nothing isolated)")
    ctx.progress(1.0, "ok")
    return f"{ctx.config_path.name} valid"


# requirements.txt entries that only tests/dev tooling import. A frozen build
# deliberately excludes them (sentinelnet.spec excludes=pytest), so they must
# never trigger a dependency install there.
DEV_ONLY = {"pytest", "httpx"}


def phase_dependencies(ctx: SetupContext) -> str:
    req_file = ctx.base / "requirements.txt"
    if not req_file.exists():
        raise SetupFailure(f"requirements.txt not found: {req_file}")
    reqs = parse_requirements(req_file.read_text(encoding="utf-8"))
    if getattr(sys, "frozen", False):
        # bundled exe: every runtime dependency is already inside the archive;
        # dev-only packages are intentionally not shipped.
        reqs = [(p, i) for p, i in reqs if p.lower() not in DEV_ONLY]
    if not reqs:
        return "no requirements listed"

    missing = []
    for i, (pip_name, import_name) in enumerate(reqs):
        ctx.check_cancel()
        ctx.progress(0.5 * (i + 1) / len(reqs), f"checking {pip_name}")
        try:
            found = importlib.util.find_spec(import_name) is not None
        except (ImportError, ValueError):
            found = False
        if not found:
            missing.append((pip_name, import_name))

    if not missing:
        ctx.log(f"all {len(reqs)} required packages present")
        ctx.progress(1.0, "all present")
        return f"{len(reqs)} packages present"

    names = ", ".join(m for m, _ in missing)
    if getattr(sys, "frozen", False):
        # sys.executable is SentinelNet.exe, NOT a python interpreter:
        # running `-m pip` on it would relaunch the bootstrapper itself in a
        # loop instead of installing anything.
        raise SetupFailure(
            f"frozen build is missing bundled package(s): {names} - rebuild "
            "the exe with them included (pip cannot install into a frozen app)")
    if not ctx.auto_install_deps:
        raise SetupFailure(
            f"missing packages: {names} - install with: "
            f"{sys.executable} -m pip install -r requirements.txt "
            "(or rerun the bootstrapper with dependency auto-install enabled)")

    ctx.log(f"installing {len(missing)} package(s): {names}", "warn")
    ctx.progress(0.55, "pip install")
    cmd = [sys.executable, "-m", "pip", "install", "-r", str(req_file)]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace")
    except OSError as e:
        raise SetupFailure(f"cannot start pip: {e}") from e
    lines = 0
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            ctx.check_cancel()
            lines += 1
            if lines <= 8 or "error" in line.lower() or "successfully installed" in line:
                ctx.log(f"pip: {line.rstrip()}", "warn" if "error" in line.lower() else "info")
            ctx.progress(min(0.95, 0.55 + 0.4 * lines / 40), "pip install")
        rc = proc.wait()
    except SetupCancelled:
        proc.terminate()                 # never leave an orphaned pip behind
        try:
            proc.wait(timeout=5)
        except Exception:                # pragma: no cover
            proc.kill()
        raise
    finally:
        if proc.stdout:
            proc.stdout.close()
    if rc != 0:
        raise SetupFailure(f"pip install failed (exit {rc})")

    still = missing_dependencies(missing)
    if still:
        raise SetupFailure(f"still missing after install: "
                           + ", ".join(m for m, _ in still))
    ctx.progress(1.0, "installed")
    return f"{len(missing)} package(s) installed"


def phase_assets(ctx: SetupContext) -> str:
    s = ctx.settings
    assets = list(getattr(getattr(s, "bootstrap", None), "assets", []) or [])
    if not assets:
        ctx.progress(1.0, "nothing to fetch")
        ctx.log("no remote assets configured (bootstrap.assets is empty)")
        return "no remote assets"

    downloaded = extracted = skipped = 0
    span = 1.0 / len(assets)

    # decide what actually needs fetching (cheap, sequential)
    todo: list[tuple[int, object, Path]] = []
    for i, a in enumerate(assets):
        ctx.check_cancel()
        dest = ctx.settings.resolve(a.dest)
        if dest.exists() and a.sha256 and sha256_of(dest).lower() == a.sha256.lower():
            ctx.log(f"asset up to date: {a.dest}")
            skipped += 1
            continue
        if dest.exists() and not a.sha256:
            ctx.log(f"asset present (no checksum): {a.dest}")
            skipped += 1
            continue
        todo.append((i, a, dest))

    # download the missing ones concurrently (each into its own progress span)
    if todo:
        ctx.log(f"fetching {len(todo)} asset(s) concurrently")

        def _fetch(item: tuple[int, object, Path]):
            i, a, dest = item
            ctx.check_cancel()
            ctx.log(f"fetching {a.url}")
            download_file(a.url, dest, ctx, i * span + span * 0.05, span * 0.7)
            return item

        with ThreadPoolExecutor(max_workers=min(4, len(todo))) as ex:
            list(ex.map(_fetch, todo))
        downloaded = len(todo)

    # verify + extract in a stable order
    for i, a in enumerate(assets):
        ctx.check_cancel()
        dest = ctx.settings.resolve(a.dest)
        base = i * span
        if a.sha256 and dest.exists():
            got = sha256_of(dest)
            if got.lower() != a.sha256.lower():
                dest.unlink(missing_ok=True)
                raise SetupFailure(f"checksum mismatch for {a.dest}: "
                                   f"expected {a.sha256[:12]}... got {got[:12]}...")
            ctx.log(f"checksum ok: {a.dest}")

        is_archive = zipfile.is_zipfile(dest) or tarfile.is_tarfile(dest)
        if a.extract and is_archive:
            target = dest.parent / (a.extract_to or dest.stem)
            ctx.progress(base + span * 0.85, f"extracting {dest.name}")
            n = extract_archive(dest, target)
            extracted += 1
            try:
                shown = target.relative_to(ctx.base)
            except ValueError:
                shown = target
            ctx.log(f"extracted {n} entries -> {shown}")
        ctx.progress(base + span, "done")

    return f"{downloaded} fetched, {extracted} extracted, {skipped} cached"


def phase_sensors(ctx: SetupContext) -> str:
    """Detect (and optionally install) tshark + Suricata, fetch ET Open rules,
    patch suricata-local.yaml for this machine, verify the capture interface."""
    s = ctx.settings
    auto = ctx.auto_install_tools and s.bootstrap.auto_install_tools

    # ------------------------------------------------------------- tshark
    ctx.progress(0.03, "tshark")
    tshark = find_tool(s.capture.tshark_path) or find_tool("tshark")
    if tshark is None and auto:
        ctx.log("tshark not found - installing (silent)", "warn")
        try:
            install_tshark(ctx)
        except SetupCancelled:
            raise
        except SetupFailure as e:
            ctx.warn(f"tshark install failed: {e}")
        tshark = find_tool(s.capture.tshark_path) or find_tool("tshark")
    if tshark:
        ctx.log(f"tshark: {tshark}")
        # persist the resolved absolute path so run.py can find it even when
        # %ProgramFiles%\Wireshark is not on PATH
        try:
            if str(tshark) != s.capture.tshark_path:
                s.save_values({"capture": {"tshark_path": str(tshark)}})
                ctx.log(f"saved capture.tshark_path = {tshark}")
        except Exception as e:  # pragma: no cover - best effort
            ctx.warn(f"could not persist tshark path: {e}")
    else:
        ctx.log("tshark not found - live capture unavailable; "
                "--demo and --pcap still work", "warn")

    # ----------------------------------------------------------- suricata
    ctx.progress(0.33, "suricata")
    suricata = find_suricata()
    if suricata is None and auto:
        ctx.log("suricata not found - installing", "warn")
        try:
            install_suricata(ctx)
        except SetupCancelled:
            raise
        except SetupFailure as e:
            ctx.warn(f"suricata install failed: {e}")
        suricata = find_suricata()
    if suricata:
        ctx.log(f"suricata: {suricata}")
    else:
        ctx.log("suricata not found - signature alerts unavailable; "
                "ML detection unaffected", "warn")

    # --------------------------------------------------------------- rules
    ctx.progress(0.60, "suricata rules")
    rules_dir = None
    if auto:
        rules_dir = ensure_rules(ctx, 0.60, 0.16)
    else:
        cand = s.resolve("data/suricata/rules")
        n = len(list(cand.glob("*.rules"))) if cand.is_dir() else 0
        if n:
            rules_dir = cand
            ctx.log(f"suricata rules cached: {n} file(s)")

    # ------------------------------------------------- suricata-local.yaml
    ctx.progress(0.78, "suricata config")
    cfg_path = s.resolve("data/suricata/suricata-local.yaml")
    if cfg_path.exists():
        log_dir = s.resolve("data/suricata")
        rule_files = sorted(p.name for p in rules_dir.glob("*.rules")) \
            if rules_dir else None
        classification = reference = None
        suri_home = suricata.parent if suricata else None
        if suri_home:
            c, r = suri_home / "classification.config", suri_home / "reference.config"
            if c.exists():
                classification = str(c)
            if r.exists():
                reference = str(r)
        # 'auto' is resolved at startup (pipeline.start) - not a valid
        # interface name for Suricata's config, so keep the template's own.
        patch_iface = s.capture.interface
        if patch_iface == "auto":
            patch_iface = None
            ctx.log("capture interface 'auto' - keeping the template's "
                    "suricata capture interface (resolved at startup)")
        try:
            original = cfg_path.read_text(encoding="utf-8", errors="replace")
            patched = patch_suricata_config(
                original, log_dir=str(log_dir),
                rule_path=str(rules_dir) if rule_files else None,
                rule_files=rule_files, classification=classification,
                reference=reference, iface=patch_iface)
            if patched != original:
                cfg_path.write_text(patched, encoding="utf-8")
                ctx.log(f"patched {cfg_path.name}: log-dir, rules, "
                        f"iface='{patch_iface or 'unchanged'}'")
            else:
                ctx.log(f"{cfg_path.name} already up to date")
        except OSError as e:
            ctx.warn(f"cannot patch {cfg_path.name}: {e}")
    else:
        ctx.warn(f"suricata config template missing: {cfg_path}")

    # --------------------------------------------------------- eve.json
    eve = s.eve_path
    if eve.exists():
        ctx.log(f"suricata eve.json: {eve}")
    else:
        hint = ("start Suricata with: suricata -c data/suricata/suricata-local.yaml "
                "-l data/suricata" if suricata else
                "install Suricata, then start it to produce eve.json")
        ctx.log(f"eve.json not found ({eve}) - signature alerts unavailable; "
                f"ML detection unaffected; {hint}", "warn")

    # ----------------------------------------------------------- interface
    ctx.progress(0.90, "capture settings")
    if tshark:
        if s.capture.interface == "auto":
            ctx.log("capture interface: auto (resolved at start via tshark -D)")
        else:
            ifaces = probe_interfaces(tshark)
            if ifaces is None:
                ctx.warn(f"could not list interfaces via {tshark.name} - "
                         "check capture permissions (wireshark group / Npcap)")
            elif not any(s.capture.interface == i or s.capture.interface in i
                         for i in ifaces):
                shown = ", ".join(ifaces[:8])
                ctx.warn(f"capture interface '{s.capture.interface}' not found; "
                         f"available: {shown}")
            else:
                ctx.log(f"capture interface ok: '{s.capture.interface}'")
    ctx.log(f"capture: iface='{s.capture.interface}' filter='{s.capture.capture_filter}' "
            f"subnet={s.capture.monitored_subnet}")
    ctx.progress(1.0, "checked")
    return (f"tshark {'ok' if tshark else 'missing'}, "
            f"suricata {'ok' if suricata else 'missing'}, "
            f"eve.json {'ok' if eve.exists() else 'missing'}")


def phase_database(ctx: SetupContext) -> str:
    from .db import Database

    s = ctx.settings
    ctx.progress(0.2, "opening database")
    path = s.db_path
    ctx.log(f"database: {path}")
    try:
        db = Database(path, s.database.retention_days,
                      alert_threshold=s.thresholds.alert)
    except Exception as e:
        raise SetupFailure(f"cannot open database: {e}") from e
    try:
        if not db.ping():
            raise SetupFailure(f"database not reachable: {path}")
        ctx.progress(0.7, "schema ready")
        counts = db.counts()
        ctx.log("schema initialized (" + ", ".join(f"{k}={v}" for k, v in counts.items()) + ")")
    finally:
        db.close()
    ctx.progress(1.0, "ready")
    total = sum(counts.values())
    return f"sqlite ready, {total} existing rows"


def phase_model(ctx: SetupContext) -> str:
    from .detector.model_meta import ModelMeta

    s = ctx.settings
    ctx.progress(0.3, "model file")
    model_path, meta_path = s.model_path, s.model_meta_path

    if not meta_path.exists():
        ctx.log(f"model metadata not found: {meta_path} - dashboard will show no "
                "scores (health reports 'model: down')", "warn")
        ctx.progress(1.0, "skipped")
        return "metadata missing"

    ctx.progress(0.6, "metadata")
    try:
        meta = ModelMeta.load(meta_path, s.model.benign_label)
    except Exception as e:
        raise SetupFailure(f"model metadata invalid: {e}") from e
    ctx.log(f"metadata ok: {len(meta.feature_names)} features, "
            f"{len(meta.classes)} classes")

    ctx.progress(0.85, "model weights")
    if model_path.exists():
        size_mb = model_path.stat().st_size / 1e6
        ctx.log(f"model present: {model_path.name} ({size_mb:.1f} MB)")

        # staleness: weights older than the metadata, or a different sklearn
        try:
            if model_path.stat().st_mtime < meta_path.stat().st_mtime:
                ctx.warn("model weights are older than the metadata - the model "
                         "may be stale (re-train or refresh the .pkl)")
            loaded_with = (json.loads(meta_path.read_text(encoding="utf-8"))
                           .get("trained_with") or {}).get("loaded_with_sklearn")
            import sklearn
            if loaded_with and loaded_with != sklearn.__version__:
                ctx.warn(f"model was trained with sklearn {loaded_with} but "
                         f"{sklearn.__version__} is installed - scores may differ")
        except Exception:                        # never fail setup on this
            log.debug("model staleness check skipped", exc_info=True)

        # pre-warm: pay the unpickle cost here, with feedback, instead of
        # freezing the window after the splash closes
        ctx.progress(0.92, "pre-loading model")
        try:
            from .detector import build_detector
            det = build_detector(s)
            st, reason = det.status()
            ctx.log(f"model pre-loaded ({reason})")
        except Exception as e:                   # degrade, do not fail
            ctx.warn(f"model pre-load failed: {e} - health will report it")

        ctx.progress(1.0, "ready")
        return f"{len(meta.feature_names)} features, {size_mb:.0f} MB model"
    ctx.log(f"model weights not found: {model_path} - health will report "
            "'model: down' until it is provided", "warn")
    ctx.progress(1.0, "metadata only")
    return "metadata ok, weights missing"


PHASES: list[Phase] = [
    Phase("preflight", "Environment preflight", 5.0, phase_preflight),
    Phase("config", "Configuration", 5.0, phase_config),
    Phase("dependencies", "Runtime dependencies", 15.0, phase_dependencies),
    Phase("assets", "Asset download & extraction", 10.0, phase_assets),
    Phase("sensors", "Sensors & tools", 45.0, phase_sensors),
    Phase("database", "Database init", 15.0, phase_database),
    Phase("model", "ML model check", 5.0, phase_model),
]


# ---------------------------------------------------------------------- state
STATE_VERSION = 1


def _config_digest(config_path: Path) -> bytes:
    """Stable digest of the config's *meaning* (not its formatting).

    The sensors phase may add keys (e.g. capture.tshark_path) and Settings can
    re-serialise the file, so hashing raw bytes would never match twice.
    """
    try:
        import yaml
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        return json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    except Exception:                                # invalid YAML -> raw bytes
        return config_path.read_bytes() if config_path.exists() else b"<missing>"


def _fingerprint(config_path: Path, auto_install_deps: bool,
                 auto_install_tools: bool, base: Path) -> str:
    """Hash of everything that would change how setup behaves."""
    h = hashlib.sha256()
    h.update(f"v{STATE_VERSION}|deps={auto_install_deps}|tools={auto_install_tools}"
             "|py={}".format(platform.python_version()).encode())
    req = base / "requirements.txt"
    h.update(req.read_bytes() if req.exists() else b"<missing>")
    h.update(_config_digest(config_path))
    return h.hexdigest()


def _state_path(config_path: Path) -> Path:
    return config_path.parent / ".sentinelnet" / "setup-state.json"


def _load_fingerprint(path: Path) -> str | None:
    try:
        return (json.loads(path.read_text(encoding="utf-8")) or {}).get("fingerprint")
    except (OSError, ValueError):
        return None


def _save_state(path: Path, fingerprint: str, report: "SetupReport") -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "version": STATE_VERSION,
            "fingerprint": fingerprint,
            "ok": report.ok,
            "elapsed": round(report.elapsed, 2),
            "phases": {k: v[0] for k, v in report.results.items()},
            "ts": time.time(),
        }, indent=2), encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------- run
@dataclass
class SetupReport:
    ok: bool
    cancelled: bool
    results: dict[str, tuple[str, str]] = field(default_factory=dict)  # key -> (status, detail)
    elapsed: float = 0.0

    @property
    def warnings(self) -> int:
        return sum(1 for st, _ in self.results.values() if st == "warn")


def run_setup(config_path: str | Path,
              emit: Callable[[dict], None],
              cancel: threading.Event | None = None,
              auto_install_deps: bool = True,
              auto_install_tools: bool = True,
              base: Path | None = None,
              overall_cap: float = 1.0,
              force: bool = False,
              skip_checks: bool = False) -> SetupReport:
    """Run every phase in order. Never raises: failures land in the report.

    overall_cap lets a launcher reserve the top of the bar for its own
    'starting application' segment (e.g. 0.95 so launch owns 95%..100%).
    auto_install_tools=False forces detect-only for tshark/Suricata/rules
    even when bootstrap.auto_install_tools is true in config.yaml.
    force=True ignores a valid cached state and re-runs every phase.
    """
    t0 = time.time()
    cancel = cancel or threading.Event()
    base = base or BASE
    config_path = Path(config_path)
    state_path = _state_path(config_path)

    # ---- warm start: identical inputs -> skip straight to launch ----------
    fingerprint = _fingerprint(config_path, auto_install_deps, auto_install_tools, base)
    if not force and _load_fingerprint(state_path) == fingerprint:
        log.info("bootstrap: environment unchanged - skipping setup phases")
        emit(ev_log("environment unchanged - skipping setup (use --force to "
                    "re-verify)", "info"))
        emit(ev_progress(1.0, "cached", 1.0, "already set up"))
        report = SetupReport(ok=True, cancelled=False, elapsed=time.time() - t0,
                             results={p.key: ("ok", "cached") for p in PHASES})
        emit({"type": "done", "ok": True, "cancelled": False,
              "results": {k: {"status": "ok", "detail": "cached"}
                          for k in report.results},
              "elapsed": round(report.elapsed, 2)})
        return report

    ctx = SetupContext(config_path=config_path, emit=emit, cancel=cancel,
                       auto_install_deps=auto_install_deps,
                       auto_install_tools=auto_install_tools,
                       base=base, force=force, state_path=state_path,
                       skip_checks=skip_checks,
                       log_path=config_path.parent / ".sentinelnet" / "bootstrap.log",
                       t0=t0)
    total_weight = sum(p.weight for p in PHASES)
    results: dict[str, tuple[str, str]] = {}
    done_weight = 0.0
    ok = True
    cancelled = False

    for phase in PHASES:
        if cancel.is_set():
            cancelled = True
            for p in PHASES[PHASES.index(phase):]:
                results[p.key] = ("skipped", "cancelled")
                emit(ev_phase(p.key, "skipped", "cancelled"))
            break

        ctx._phase_key = phase.key
        ctx._phase_warned = False
        ctx.overall_offset = (done_weight / total_weight) * overall_cap
        ctx.overall_span = (phase.weight / total_weight) * overall_cap
        emit(ev_phase(phase.key, "start"))
        emit(ev_progress(ctx.overall_offset, phase.key, 0.0, phase.title))
        try:
            ctx.check_cancel()          # honour an abort raised at phase start
            detail = phase.fn(ctx)
            st = "warn" if ctx._phase_warned else "ok"
            results[phase.key] = (st, detail)
            emit(ev_phase(phase.key, st, detail))
        except SetupCancelled:
            cancelled = True
            results[phase.key] = ("skipped", "cancelled")
            emit(ev_phase(phase.key, "skipped", "cancelled"))
            for p in PHASES[PHASES.index(phase) + 1:]:
                results[p.key] = ("skipped", "cancelled")
                emit(ev_phase(p.key, "skipped", "cancelled"))
            break
        except SetupFailure as e:
            results[phase.key] = ("fail", str(e))
            emit(ev_phase(phase.key, "fail", str(e)))
            emit(ev_log(f"[{phase.title}] {e}", "error"))
            ok = False
            for p in PHASES[PHASES.index(phase) + 1:]:
                results[p.key] = ("skipped", "previous phase failed")
                emit(ev_phase(p.key, "skipped", "previous phase failed"))
            break
        except Exception as e:  # unexpected - still degrade honestly
            log.exception("phase %s crashed", phase.key)
            results[phase.key] = ("fail", f"unexpected error: {e}")
            emit(ev_phase(phase.key, "fail", f"unexpected error: {e}"))
            ok = False
            for p in PHASES[PHASES.index(phase) + 1:]:
                results[p.key] = ("skipped", "previous phase failed")
                emit(ev_phase(p.key, "skipped", "previous phase failed"))
            break
        done_weight += phase.weight
        emit(ev_progress((done_weight / total_weight) * overall_cap,
                         phase.key, 1.0, "done"))

    report = SetupReport(ok=ok and not cancelled, cancelled=cancelled,
                         results=results, elapsed=time.time() - t0)
    if report.ok:
        # save the fingerprint of the *final* config (a phase may have added
        # keys), so the next launch is a genuine cache hit
        _save_state(state_path,
                    _fingerprint(config_path, auto_install_deps,
                                 auto_install_tools, base), report)
    emit({"type": "done", "ok": report.ok, "cancelled": report.cancelled,
          "results": {k: {"status": v[0], "detail": v[1]} for k, v in results.items()},
          "elapsed": round(report.elapsed, 2)})
    return report
