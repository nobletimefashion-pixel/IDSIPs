"""Bootstrapper engine: phases, events, dependency parsing, asset handling,
and the sensors/tools phase (tshark, Suricata, rules, config patching)."""
from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import threading
import zipfile
from pathlib import Path

import pytest
import yaml

from backend.bootstrap import (
    DEFAULT_RULES_URL,
    DEFAULT_SURICATA_URL,
    DEFAULT_WIRESHARK_URL,
    PHASES,
    SetupContext,
    SetupFailure,
    extract_archive,
    find_tool,
    missing_dependencies,
    parse_requirements,
    patch_suricata_config,
    run_setup,
    sha256_of,
)


# ---------------------------------------------------------------- fixtures
def write_config(tmp_path: Path, extra: dict | None = None) -> Path:
    cfg = {
        "platform": "linux",
        "capture": {"interface": "lo", "monitored_subnet": "10.9.0.0/24"},
        "model": {"path": "models/nope.pkl", "meta_path": "models/nope.json"},
        "suricata": {"eve_path": str(tmp_path / "missing_eve.json")},
        "database": {"path": str(tmp_path / "boot.db")},
        "response": {"adapter": "noop", "dry_run": True},
        "server": {"host": "127.0.0.1", "port": 18080},
        # Hermetic: tests must never hit the network or install system tools.
        "bootstrap": {"auto_install_tools": False},
    }
    if extra:
        for k, v in extra.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


class Recorder:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def __call__(self, ev: dict) -> None:
        self.events.append(ev)

    @property
    def phases(self) -> list[tuple[str, str, str]]:
        """(phase, status, detail) for every terminal phase event."""
        return [(e["phase"], e["status"], e.get("detail", ""))
                for e in self.events if e["type"] == "phase" and e["status"] != "start"]

    @property
    def overall(self) -> list[float]:
        return [e["overall"] for e in self.events if e["type"] == "progress"]


def make_ctx(tmp_path: Path, cfg_path: Path) -> SetupContext:
    """SetupContext wired like phase_config would leave it (settings loaded)."""
    from backend.settings import Settings
    return SetupContext(config_path=cfg_path, emit=lambda ev: None,
                        cancel=threading.Event(),
                        settings=Settings.load(cfg_path), base=tmp_path)


# ---------------------------------------------------------- requirements
def test_parse_requirements_handles_comments_markers_extras():
    text = """
    fastapi>=0.110
    uvicorn[standard]>=0.29   # server
    PyYAML>=6.0
    ldap3>=2.9 ; platform_system == "Linux"
    -e git+https://example.com/x
    """
    reqs = parse_requirements(text)
    names = [n for n, _ in reqs]
    assert names == ["fastapi", "uvicorn", "PyYAML", "ldap3"]
    assert dict(reqs)["PyYAML"] == "yaml"
    assert dict(reqs)["uvicorn"] == "uvicorn"


def test_missing_dependencies_flags_unknown_module():
    reqs = [("definitely-not-a-package-xyz", "definitely_not_a_package_xyz")]
    assert missing_dependencies(reqs) == reqs
    assert missing_dependencies([("pyyaml", "yaml")]) == []   # installed in test env


# -------------------------------------------------------------- archive
def test_extract_archive_rejects_zip_slip(tmp_path):
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../outside.txt", "pwned")
    with pytest.raises(SetupFailure, match="escapes"):
        extract_archive(evil, tmp_path / "out")


def test_extract_archive_ok(tmp_path):
    arc = tmp_path / "bundle.zip"
    with zipfile.ZipFile(arc, "w") as zf:
        zf.writestr("rules/et.rules", "alert tcp any any -> any any (sid:1;)")
    n = extract_archive(arc, tmp_path / "out")
    assert n == 1
    assert (tmp_path / "out" / "rules" / "et.rules").exists()


def test_sha256_of(tmp_path):
    f = tmp_path / "blob.bin"
    f.write_bytes(b"sentinelnet")
    assert sha256_of(f) == hashlib.sha256(b"sentinelnet").hexdigest()


# ---------------------------------------------------------- full run
def test_run_setup_happy_path(tmp_path):
    cfg = write_config(tmp_path)
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)

    assert report.ok, report.results
    assert not report.cancelled
    # every phase ran; 'warn' is allowed (sensors/model degrade honestly)
    assert {p.key for p in PHASES} <= set(report.results)
    assert all(st in ("ok", "warn") for st, _ in report.results.values())
    assert report.results["config"][0] == "ok"
    assert report.results["database"][0] == "ok"
    # events: phases in order, progress bounded & ending at 1.0
    order = [p for p, _, _ in rec.phases]
    assert order == [p.key for p in PHASES]
    assert rec.overall and rec.overall[0] == 0.0
    assert all(0.0 <= v <= 1.0 for v in rec.overall)
    assert rec.overall[-1] == 1.0
    assert rec.events[-1]["type"] == "done" and rec.events[-1]["ok"]
    # database really created
    assert (tmp_path / "boot.db").exists()


def test_run_setup_bad_config_fails_fast(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("platform: [unclosed", encoding="utf-8")
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)

    assert not report.ok
    assert report.results["config"][0] == "fail"
    # later phases are skipped, earlier one succeeded
    assert report.results["preflight"][0] == "ok"
    assert report.results["model"][0] == "skipped"
    assert report.results["database"][0] == "skipped"
    assert rec.events[-1]["ok"] is False


def test_run_setup_missing_config_file(tmp_path):
    rec = Recorder()
    report = run_setup(tmp_path / "nope.yaml", emit=rec, auto_install_deps=False)
    assert not report.ok
    assert report.results["config"][0] == "fail"
    assert "not found" in report.results["config"][1]


def test_run_setup_cancel_before_start(tmp_path):
    cfg = write_config(tmp_path)
    cancel = threading.Event()
    cancel.set()
    rec = Recorder()
    report = run_setup(cfg, emit=rec, cancel=cancel)

    assert report.cancelled and not report.ok
    assert all(st == "skipped" for st, _ in report.results.values())


def test_run_setup_cancel_midway(tmp_path):
    """Cancelling during phase 1 must skip the rest without crashing."""
    cfg = write_config(tmp_path)
    cancel = threading.Event()
    rec = Recorder()

    def emit(ev: dict) -> None:
        rec(ev)
        if ev.get("type") == "phase" and ev["phase"] == "config" \
                and ev["status"] == "start":
            cancel.set()

    report = run_setup(cfg, emit=emit, cancel=cancel)
    assert report.cancelled
    assert report.results["preflight"][0] == "ok"
    assert report.results["config"][0] == "skipped"
    assert report.results["assets"][0] == "skipped"


# ---------------------------------------------------------- asset phase
def test_asset_download_checksum_extract(tmp_path):
    # build a zip we will "download" over file://
    bundle = tmp_path / "src" / "rules.zip"
    bundle.parent.mkdir()
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("et/open.rules", "alert ...")
    digest = sha256_of(bundle)

    cfg = write_config(tmp_path, {"bootstrap": {"assets": [{
        "url": bundle.as_uri(),
        "dest": "data/assets/rules.zip",
        "sha256": digest,
        "extract": True,
        "extract_to": "rules",
    }]}})
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)

    assert report.ok, report.results
    assert (tmp_path / "data" / "assets" / "rules.zip").exists()
    assert (tmp_path / "data" / "assets" / "rules" / "et" / "open.rules").exists()
    assert "1 fetched" in report.results["assets"][1]


def test_asset_bad_checksum_fails(tmp_path):
    src = tmp_path / "src" / "blob.bin"
    src.parent.mkdir()
    src.write_bytes(b"payload")
    cfg = write_config(tmp_path, {"bootstrap": {"assets": [{
        "url": src.as_uri(), "dest": "data/assets/blob.bin",
        "sha256": "0" * 64,
    }]}})
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert not report.ok
    assert report.results["assets"][0] == "fail"
    assert "checksum" in report.results["assets"][1]
    assert not (tmp_path / "data" / "assets" / "blob.bin").exists()


def test_asset_cached_when_present(tmp_path):
    dest = tmp_path / "data" / "assets" / "cached.bin"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"already here")
    cfg = write_config(tmp_path, {"bootstrap": {"assets": [{
        "url": "http://127.0.0.1:9/never-fetched",
        "dest": "data/assets/cached.bin",
    }]}})
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert report.ok
    assert "1 cached" in report.results["assets"][1]
    # cached file untouched
    assert dest.read_bytes() == b"already here"


# ---------------------------------------------------------- deps phase
def test_missing_dep_fails_without_install(tmp_path, monkeypatch):
    cfg = write_config(tmp_path)
    monkeypatch.setattr("backend.bootstrap.importlib.util.find_spec",
                        lambda name: None)
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert not report.ok
    assert report.results["dependencies"][0] == "fail"
    assert "missing packages" in report.results["dependencies"][1]
    assert report.results["assets"][0] == "skipped"


def test_frozen_build_never_spawns_pip(tmp_path, monkeypatch):
    """Regression: sys.executable IS the frozen exe, so `-m pip` on it
    relaunches the bootstrapper splash in an endless loop."""
    cfg = write_config(tmp_path)
    monkeypatch.setattr("backend.bootstrap.sys.frozen", True, raising=False)
    monkeypatch.setattr("backend.bootstrap.importlib.util.find_spec",
                        lambda name: None)
    calls: list[list[str]] = []

    def forbid_popen(cmd, *a, **k):  # pragma: no cover - must never run
        calls.append(list(cmd))
        raise AssertionError("pip spawn attempted in frozen build")

    monkeypatch.setattr("backend.bootstrap.subprocess.Popen", forbid_popen)
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=True)
    assert calls == []
    assert not report.ok
    assert report.results["dependencies"][0] == "fail"
    assert "frozen build" in report.results["dependencies"][1]


def test_frozen_build_skips_dev_only_requirements(tmp_path, monkeypatch):
    """pytest/httpx are excluded from the exe; they must not be probed."""
    cfg = write_config(tmp_path)
    monkeypatch.setattr("backend.bootstrap.sys.frozen", True, raising=False)
    probed: list[str] = []

    def fake_find_spec(name):
        probed.append(name)
        return object()          # everything bundled looks present

    monkeypatch.setattr("backend.bootstrap.importlib.util.find_spec",
                        fake_find_spec)
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=True)
    assert report.ok, report.results
    assert "pytest" not in probed and "httpx" not in probed
    assert report.results["dependencies"][0] == "ok"


# ------------------------------------------------------ tools: pure helpers
def test_pinned_tool_urls_are_official_https():
    assert DEFAULT_WIRESHARK_URL.startswith("https://")
    assert DEFAULT_WIRESHARK_URL.endswith(".exe")
    assert DEFAULT_SURICATA_URL.startswith("https://")
    assert DEFAULT_SURICATA_URL.endswith(".msi")
    assert DEFAULT_RULES_URL.startswith("https://")
    assert DEFAULT_RULES_URL.endswith(".tar.gz")


def test_find_tool_absolute_and_path(tmp_path):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    assert find_tool(str(exe)) == exe
    assert find_tool(str(tmp_path / "nope")) is None
    assert find_tool("") is None
    # bare name resolves through PATH (python interpreter always exists)
    assert find_tool(Path(sys.executable).name) is not None


def test_patch_suricata_config_rewrites_machine_paths():
    template = (
        "default-log-dir: C:\\Users\\Old\\data\\suricata\n"
        "outputs:\n  - eve-log:\n      filename: eve.json\n"
        "af-packet:\n  - interface: eth0\n    cluster-id: 99\n"
        "pcap:\n  - interface: eth0\n"
        "default-rule-path: C:\\Program Files\\Suricata\\rules\n"
        "rule-files:\n"
        " - http-events.rules\n"
        " - dns-events.rules\n"
        "classification-file: C:\\\\Program Files\\\\Suricata\\classification.config\n"
        "reference-config-file: C:\\\\Program Files\\\\Suricata\\reference.config\n"
    )
    out = patch_suricata_config(
        template,
        log_dir="/opt/sentinelnet/data/suricata",
        rule_path="/opt/sentinelnet/data/suricata/rules",
        rule_files=["emerging.rules", "emerging-scan.rules"],
        classification="/opt/suricata/classification.config",
        reference="/opt/suricata/reference.config",
        iface="Wi-Fi",
    )
    assert "default-log-dir: /opt/sentinelnet/data/suricata" in out
    assert "default-rule-path: /opt/sentinelnet/data/suricata/rules" in out
    assert " - emerging.rules\n" in out and " - emerging-scan.rules\n" in out
    assert "http-events.rules" not in out
    assert "classification-file: /opt/suricata/classification.config" in out
    assert "reference-config-file: /opt/suricata/reference.config" in out
    assert "  - interface: Wi-Fi\n    cluster-id: 99" in out   # af-packet
    assert "pcap:\n  - interface: Wi-Fi\n" in out
    # untouched content survives (comment-preserving patcher)
    assert "eve-log:" in out and "filename: eve.json" in out


def test_patch_suricata_config_keeps_rules_block_when_no_new_rules():
    template = ("default-log-dir: X\n"
                "rule-files:\n - http-events.rules\n"
                "af-packet:\n  - interface: eth0\n")
    out = patch_suricata_config(template, log_dir="/new", iface="eth1")
    assert " - http-events.rules" in out          # untouched
    assert "default-rule-path" not in out         # not injected
    assert "  - interface: eth1" in out


# ------------------------------------------------------ tools: sensors phase
def test_sensors_phase_detect_only_never_installs(tmp_path, monkeypatch):
    """auto_install_tools=false (fixture default) -> zero install/download calls."""
    cfg = write_config(tmp_path)

    def forbid(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("install/download attempted in detect-only mode")

    monkeypatch.setattr("backend.bootstrap.install_tshark", forbid)
    monkeypatch.setattr("backend.bootstrap.install_suricata", forbid)
    monkeypatch.setattr("backend.bootstrap.ensure_rules", forbid)
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert report.results["sensors"][0] in ("ok", "warn")


def test_run_setup_param_overrides_config_tool_flag(tmp_path, monkeypatch):
    """CLI --no-install-tools (param False) wins over config auto_install_tools."""
    calls: list[str] = []
    cfg = write_config(tmp_path, {"bootstrap": {"auto_install_tools": True}})
    monkeypatch.setattr("backend.bootstrap.find_suricata", lambda: None)
    monkeypatch.setattr("backend.bootstrap.install_suricata",
                        lambda ctx: calls.append("suricata"))
    monkeypatch.setattr("backend.bootstrap.ensure_rules",
                        lambda ctx, a, b: calls.append("rules"))
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False,
                       auto_install_tools=False)
    assert report.results["sensors"][0] in ("ok", "warn")
    assert calls == []


def test_sensors_phase_installs_when_enabled(tmp_path, monkeypatch):
    """auto_install_tools=true + missing tools -> installers + rules are invoked,
    and the phase finishes warn (tools still absent after fake install)."""
    calls: list[str] = []
    cfg = write_config(tmp_path, {
        "bootstrap": {"auto_install_tools": True,
                      "rules_url": "file:///never/fetched-in-this-test.tar.gz"},
        "capture": {"tshark_path": str(tmp_path / "no-tshark")},
    })
    monkeypatch.setattr("backend.bootstrap.find_tool", lambda name: None)
    monkeypatch.setattr("backend.bootstrap.find_suricata", lambda: None)
    monkeypatch.setattr("backend.bootstrap.install_tshark",
                        lambda ctx: calls.append("tshark") or False)
    monkeypatch.setattr("backend.bootstrap.install_suricata",
                        lambda ctx: calls.append("suricata") or False)
    monkeypatch.setattr("backend.bootstrap.ensure_rules",
                        lambda ctx, a, b: calls.append("rules"))
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert calls == ["tshark", "suricata", "rules"]
    assert report.results["sensors"][0] == "warn"   # still missing -> honest warn
    assert "tshark missing" in report.results["sensors"][1]


def test_sensors_phase_reports_ok_when_tools_present(tmp_path, monkeypatch):
    # minimal local template + eve.json so nothing in the phase has to warn
    tpl_dir = tmp_path / "data" / "suricata"
    tpl_dir.mkdir(parents=True)
    (tpl_dir / "suricata-local.yaml").write_text(
        "default-log-dir: old\naf-packet:\n  - interface: eth0\n", encoding="utf-8")
    (tmp_path / "missing_eve.json").write_text("", encoding="utf-8")
    cfg = write_config(tmp_path, {"capture": {"tshark_path": "tshark"}})
    monkeypatch.setattr("backend.bootstrap.find_tool",
                        lambda name: Path("/fake/") / name)
    monkeypatch.setattr("backend.bootstrap.find_suricata",
                        lambda: Path("/fake/suricata"))
    monkeypatch.setattr("backend.bootstrap.probe_interfaces",
                        lambda tshark: ["lo", "eth0"])
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert report.results["sensors"][0] == "ok"
    assert "tshark ok" in report.results["sensors"][1]
    assert "suricata ok" in report.results["sensors"][1]


def test_sensors_phase_warns_when_configured_iface_missing(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, {"capture": {"interface": "Wi-Fi",
                                              "tshark_path": "tshark"}})
    monkeypatch.setattr("backend.bootstrap.find_tool",
                        lambda name: Path("/fake/") / name)
    monkeypatch.setattr("backend.bootstrap.find_suricata",
                        lambda: Path("/fake/suricata"))
    monkeypatch.setattr("backend.bootstrap.probe_interfaces",
                        lambda tshark: ["lo", "eth0"])
    logs: list[str] = []
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    warns = [e["msg"] for e in rec.events
             if e["type"] == "log" and e.get("level") == "warn"]
    assert any("interface 'Wi-Fi' not found" in w for w in warns)
    assert any("available: lo, eth0" in w for w in warns)


# ------------------------------------------------------ tools: rules + config
def _make_rules_tarball(dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz") as tf:
        for name in ("emerging.rules", "emerging-scan.rules"):
            data = f"# {name}\nalert tcp any any -> any any (sid:1;)\n".encode()
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return dest


def test_ensure_rules_downloads_extracts_and_caches(tmp_path, monkeypatch):
    tarball = _make_rules_tarball(tmp_path / "src" / "emerging.rules.tar.gz")
    cfg = write_config(tmp_path, {"bootstrap": {
        "auto_install_tools": True, "rules_url": tarball.as_uri()}})
    ctx = make_ctx(tmp_path, cfg)
    from backend.bootstrap import ensure_rules

    out = ensure_rules(ctx, 0.0, 1.0)
    assert out is not None and out == tmp_path / "data" / "suricata" / "rules"
    assert sorted(p.name for p in out.glob("*.rules")) == \
        ["emerging-scan.rules", "emerging.rules"]

    # second call: cached, and the source tarball is not re-read
    monkeypatch.setattr("backend.bootstrap.download_file",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("re-downloaded cached rules")))
    assert ensure_rules(ctx, 0.0, 1.0) == out


def test_ensure_rules_failure_warns_not_raises(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, {"bootstrap": {
        "auto_install_tools": True, "rules_url": "file:///nonexistent.tar.gz"}})
    ctx = make_ctx(tmp_path, cfg)
    from backend.bootstrap import ensure_rules
    assert ensure_rules(ctx, 0.0, 1.0) is None   # warn, degrade


def test_sensors_phase_patches_local_template(tmp_path, monkeypatch):
    """With tools 'present' + rules cached, the phase rewrites the local
    suricata-local.yaml template for this machine (log-dir, rules, iface)."""
    suri_dir = tmp_path / "opt" / "suricata"
    suri_dir.mkdir(parents=True)
    (suri_dir / "classification.config").write_text("config reference", encoding="utf-8")
    (suri_dir / "reference.config").write_text("config reference", encoding="utf-8")

    tpl_dir = tmp_path / "data" / "suricata"
    tpl_dir.mkdir(parents=True)
    (tpl_dir / "suricata-local.yaml").write_text(
        "default-log-dir: C:\\Users\\Old\\suricata\n"
        "af-packet:\n  - interface: eth0\n"
        "pcap:\n  - interface: eth0\n"
        "default-rule-path: C:\\Program Files\\Suricata\\rules\n"
        "rule-files:\n - http-events.rules\n"
        "classification-file: old\n"
        "reference-config-file: old\n", encoding="utf-8")
    (tpl_dir / "rules").mkdir()
    (tpl_dir / "rules" / "emerging.rules").write_text("alert tcp any any -> any any (sid:1;)\n",
                                                      encoding="utf-8")

    cfg = write_config(tmp_path, {"capture": {"interface": "Wi-Fi",
                                              "tshark_path": "tshark"}})
    monkeypatch.setattr("backend.bootstrap.find_tool",
                        lambda name: suri_dir / name)
    monkeypatch.setattr("backend.bootstrap.find_suricata",
                        lambda: suri_dir / "suricata")
    monkeypatch.setattr("backend.bootstrap.probe_interfaces",
                        lambda tshark: ["Wi-Fi", "Ethernet"])
    rec = Recorder()
    report = run_setup(cfg, emit=rec, auto_install_deps=False)
    assert report.results["sensors"][0] in ("ok", "warn")

    patched = (tpl_dir / "suricata-local.yaml").read_text(encoding="utf-8")
    assert f"default-log-dir: {tpl_dir}" in patched
    assert f"default-rule-path: {tpl_dir / 'rules'}" in patched
    assert " - emerging.rules\n" in patched
    assert " - http-events.rules" not in patched
    assert "  - interface: Wi-Fi" in patched
    assert f"classification-file: {suri_dir / 'classification.config'}" in patched
    assert f"reference-config-file: {suri_dir / 'reference.config'}" in patched
    # interface probe passed -> no iface warning
    warns = [e["msg"] for e in rec.events
             if e["type"] == "log" and e.get("level") == "warn"]
    assert not any("not found" in w and "interface" in w for w in warns)


# ------------------------------------------------- fast path / state file
def test_run_setup_writes_state_and_fast_paths_unchanged(tmp_path):
    cfg = write_config(tmp_path)
    rec1 = Recorder()
    r1 = run_setup(cfg, emit=rec1, auto_install_deps=False)
    assert r1.ok
    state = tmp_path / ".sentinelnet" / "setup-state.json"
    assert state.exists()

    rec2 = Recorder()
    r2 = run_setup(cfg, emit=rec2, auto_install_deps=False)
    assert r2.ok
    # cached run executes no phases and still ends at 100%
    assert rec2.phases == []
    assert rec2.overall and rec2.overall[-1] == 1.0
    assert rec2.events[-1]["type"] == "done" and rec2.events[-1]["ok"]


def test_run_setup_force_reruns_every_phase(tmp_path):
    cfg = write_config(tmp_path)
    run_setup(cfg, emit=Recorder(), auto_install_deps=False)
    rec = Recorder()
    r = run_setup(cfg, emit=rec, auto_install_deps=False, force=True)
    assert r.ok
    assert [p for p, _, _ in rec.phases] == [p.key for p in PHASES]


def test_run_setup_state_invalidated_by_config_change(tmp_path):
    cfg = write_config(tmp_path)
    run_setup(cfg, emit=Recorder(), auto_install_deps=False)
    # a real setting change (not a comment) must invalidate the cache
    cfg.write_text(cfg.read_text(encoding="utf-8").replace(
        "10.9.0.0/24", "10.9.1.0/24"), encoding="utf-8")
    rec = Recorder()
    run_setup(cfg, emit=rec, auto_install_deps=False)
    assert [p for p, _, _ in rec.phases] == [p.key for p in PHASES]


# --------------------------------------------------------- download retry
def test_download_file_retries_then_succeeds(tmp_path, monkeypatch):
    import backend.bootstrap as B

    calls = {"n": 0}

    class FakeResp:
        def __init__(self, data: bytes):
            self._d = data
            self.headers = {"Content-Length": str(len(data))}

        def read(self, n: int = -1) -> bytes:
            d, self._d = self._d, b""
            return d

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=0):
        calls["n"] += 1
        if calls["n"] < 3:
            raise OSError("transient")
        return FakeResp(b"payload")

    monkeypatch.setattr(B.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(B.time, "sleep", lambda *_: None)

    dest = tmp_path / "a.bin"
    ctx = make_ctx(tmp_path, write_config(tmp_path))
    B.download_file("http://example.invalid/a", dest, ctx, 0.0, 1.0, retries=3)

    assert dest.read_bytes() == b"payload"
    assert calls["n"] == 3


def test_download_file_gives_up_after_retries(tmp_path, monkeypatch):
    import backend.bootstrap as B

    def fake_urlopen(req, timeout=0):
        raise OSError("always down")

    monkeypatch.setattr(B.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(B.time, "sleep", lambda *_: None)

    ctx = make_ctx(tmp_path, write_config(tmp_path))
    with pytest.raises(SetupFailure):
        B.download_file("http://example.invalid/a", tmp_path / "a.bin",
                        ctx, 0.0, 1.0, retries=2)
    assert not (tmp_path / "a.bin").exists()
    assert not (tmp_path / "a.bin.part").exists()


# --------------------------------------------------------- skip-checks flag
def test_skip_checks_skips_preflight_probes(tmp_path):
    cfg = write_config(tmp_path)
    rec = Recorder()
    run_setup(cfg, emit=rec, auto_install_deps=False, skip_checks=True)
    msgs = [e["msg"] for e in rec.events if e["type"] == "log"]
    assert any("preflight probes skipped" in m for m in msgs)
    assert not any("numpy/scikit-learn import ok" in m for m in msgs)
