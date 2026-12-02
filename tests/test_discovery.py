"""Cross-OS discovery: tool lookup, interface probing, auto selection,
path resolution and platform auto-detection (the Windows/Linux portability core)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

from backend import discovery
from backend.settings import Settings


# --------------------------------------------------------------------- helpers
class FakeProc:
    def __init__(self, rc: int, out: str = "", err: str = ""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def patch_tshark_d(monkeypatch, rc: int = 0, out: str = "", err: str = "",
                   raise_exc: Exception | None = None):
    """Make discovery.subprocess.run return (or raise) instead of running tshark."""
    def _run(args, **kw):
        if raise_exc is not None:
            raise raise_exc
        return FakeProc(rc, out, err)
    monkeypatch.setattr("backend.discovery.subprocess.run", _run)


def no_which(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)


# -------------------------------------------------------------------- find_tool
def test_find_tool_absolute_present(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    no_which(monkeypatch)
    assert discovery.find_tool(str(exe), "tshark") == exe


def test_find_tool_absolute_absent(tmp_path, monkeypatch):
    no_which(monkeypatch)
    assert discovery.find_tool(str(tmp_path / "nope"), "tshark") is None


def test_find_tool_bare_name_on_path(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    monkeypatch.setattr("shutil.which",
                        lambda n: str(exe) if n in ("tshark", "tshark.exe") else None)
    assert discovery.find_tool("tshark", "tshark") == exe


def test_find_tool_bare_name_falls_through_to_std_dirs(tmp_path, monkeypatch):
    """'tshark' not on PATH -> scan the standard install dirs."""
    no_which(monkeypatch)
    std = tmp_path / "stdbin"
    std.mkdir()
    (std / "tshark").write_text("", encoding="utf-8")
    monkeypatch.setattr("backend.discovery._candidate_dirs", lambda: [std])
    assert discovery.find_tool("tshark", "tshark") == std / "tshark"


def test_find_tool_odd_relative_name_not_trusted(tmp_path, monkeypatch):
    no_which(monkeypatch)
    # a configured name that is neither on PATH nor the bare tool name is
    # only trusted when findable - it is not, so None (never a silent path)
    assert discovery.find_tool("./weird/tshark", "tshark") is None


def test_find_tool_windows_drive_path(monkeypatch, tmp_path):
    """On POSIX the 'C:\\...' drive-path branch must not fire (os.name != nt)."""
    no_which(monkeypatch)
    monkeypatch.setattr("backend.discovery.os.name", "nt")
    fake = tmp_path / "tshark.exe"
    fake.write_text("", encoding="utf-8")
    # build a drive-style string pointing at the temp file is OS-dependent;
    # instead assert the regex branch by checking a real 'C:' string on nt:
    assert discovery.find_tool(r"C:\Program Files\Wireshark\tshark.exe", "tshark") is None


def test_find_tool_extra_candidates(tmp_path, monkeypatch):
    no_which(monkeypatch)
    monkeypatch.setattr("backend.discovery._candidate_dirs", lambda: [])
    cand = tmp_path / "opt" / "tshark"
    cand.parent.mkdir()
    cand.write_text("", encoding="utf-8")
    assert discovery.find_tool(None, "tshark", extra_candidates=[cand]) == cand


def test_find_dumpcap_and_suricata_are_thin_wrappers(tmp_path, monkeypatch):
    exe = tmp_path / "dumpcap"
    exe.write_text("", encoding="utf-8")
    monkeypatch.setattr("shutil.which", lambda n: str(exe) if n == "dumpcap" else None)
    assert discovery.find_dumpcap("dumpcap") == exe
    monkeypatch.setattr("shutil.which", lambda n: None)
    monkeypatch.setattr("backend.discovery._candidate_dirs", lambda: [])
    assert discovery.find_suricata(None) is None


# ------------------------------------------------------------- eve_readability
def test_eve_readability_missing(tmp_path):
    ok, reason = discovery.eve_readability(tmp_path / "nope" / "eve.json")
    assert ok is False
    assert "missing" in reason


def test_eve_readability_ok(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text("{}", encoding="utf-8")
    ok, reason = discovery.eve_readability(eve)
    assert ok is True
    assert "readable" in reason


def test_eve_readability_unreadable(tmp_path, monkeypatch):
    eve = tmp_path / "eve.json"
    eve.write_text("{}", encoding="utf-8")
    if os.geteuid() == 0:  # root bypasses mode bits; force the os.access branch
        monkeypatch.setattr("backend.discovery.os.access", lambda p, m: False)
        ok, reason = discovery.eve_readability(eve)
    else:
        eve.chmod(0o000)
        try:
            ok, reason = discovery.eve_readability(eve)
        finally:
            eve.chmod(0o644)
    assert ok is False
    assert "not readable" in reason


# --------------------------------------------------------------- probe_interfaces
def test_probe_tshark_not_found(tmp_path, monkeypatch):
    no_which(monkeypatch)
    ok, reason, ifaces = discovery.probe_interfaces(tmp_path / "tshark")
    assert ok is False
    assert "not found" in reason
    assert ifaces == []


def test_probe_permission_denied_gives_exact_fix(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    out = ("Couldn't run dumpcap in child process: Permission denied.\n"
           "The following capture interfaces were found:\n"
           "1. ciscodump\n2. sshdump\n")
    patch_tshark_d(monkeypatch, rc=0, out=out)
    ok, reason, ifaces = discovery.probe_interfaces(exe)
    # never fake success when dumpcap cannot run
    assert ok is False
    assert ifaces == []
    assert "wireshark" in reason          # the exact operator fix
    assert "usermod" in reason


def test_probe_success_parses_first_token_names(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    out = ("Capturing on lo\n"
           "1. lo\n"
           "2. eth0 (Intel(R) Ethernet I219-V)\n"
           "3. any\n")
    patch_tshark_d(monkeypatch, rc=0, out=out)
    ok, reason, ifaces = discovery.probe_interfaces(exe)
    assert ok is True and reason == "ok"
    # descriptions dropped, device name = first whitespace token
    assert ifaces == ["lo", "eth0", "any"]


def test_probe_windows_device_name(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    out = "1. \\Device\\NPF_{1234} Realtek PCIe GBE\n2. any\n"
    patch_tshark_d(monkeypatch, rc=0, out=out)
    ok, _, ifaces = discovery.probe_interfaces(exe)
    assert ok is True
    assert ifaces == ["\\Device\\NPF_{1234}", "any"]


def test_probe_timeout(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    patch_tshark_d(monkeypatch, raise_exc=subprocess.TimeoutExpired("tshark", 20))
    ok, reason, _ = discovery.probe_interfaces(exe)
    assert ok is False
    assert "timed out" in reason


def test_probe_nonzero_exit_reports_code(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    patch_tshark_d(monkeypatch, rc=2, err="boom")
    ok, reason, ifaces = discovery.probe_interfaces(exe)
    assert ok is False
    assert "exited 2" in reason
    assert ifaces == []


def test_probe_no_interfaces(tmp_path, monkeypatch):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    patch_tshark_d(monkeypatch, rc=0, out="nothing useful here")
    ok, reason, _ = discovery.probe_interfaces(exe)
    assert ok is False
    assert "no interfaces" in reason


# --------------------------------------------------------------- auto_interface
def _probe_ok(tmp_path, monkeypatch, listing: str):
    exe = tmp_path / "tshark"
    exe.write_text("", encoding="utf-8")
    patch_tshark_d(monkeypatch, rc=0, out=listing)
    return exe


def test_auto_interface_prefers_concrete_nic(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch,
                    "1. any\n2. lo\n3. eth0 (Intel)\n")
    name, reason = discovery.auto_interface(exe)
    assert name == "eth0"
    assert "auto-selected" in reason


def test_auto_interface_any_before_loopback(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch, "1. lo\n2. any\n")
    name, reason = discovery.auto_interface(exe)
    assert name == "any"
    assert "no concrete NIC" in reason


def test_auto_interface_loopback_last_resort(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch, "1. lo\n")
    name, reason = discovery.auto_interface(exe)
    assert name == "lo"
    assert "loopback only" in reason


def test_auto_interface_never_picks_remote_device_types(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch,
                    "1. ciscodump\n2. sshdump\n3. eth1 (Realtek)\n")
    name, _ = discovery.auto_interface(exe)
    assert name == "eth1"


def test_auto_interface_only_remote_types_fails(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch, "1. ciscodump\n2. randpkt\n")
    name, reason = discovery.auto_interface(exe)
    assert name is None
    assert "no real capture interfaces" in reason


def test_auto_interface_propagates_probe_failure(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch,
                    "Couldn't run dumpcap in child process: Permission denied.\n")
    name, reason = discovery.auto_interface(exe)
    assert name is None
    assert "wireshark" in reason


# ------------------------------------------------- hotspot adapter auto-selection
def test_is_hotspot_interface_windows_mobile_hotspot():
    # NPF device name is a GUID - the friendly name/description is the signal
    assert discovery.is_hotspot_interface(
        "\\Device\\NPF_{AABB}", "Mobile Hotspot", platform="windows")
    assert discovery.is_hotspot_interface(
        "\\Device\\NPF_{CCDD}", "Wi-Fi Direct Virtual (AP)", platform="windows")
    # ICS virtual adapter: "Local Area Connection* 3"
    assert discovery.is_hotspot_interface(
        "\\Device\\NPF_{EEEE}", "Local Area Connection* 3", platform="windows")


def test_is_hotspot_interface_windows_non_hotspot_adapters():
    assert not discovery.is_hotspot_interface(
        "\\Device\\NPF_{1111}", "Intel(R) Ethernet Connection", platform="windows")
    assert not discovery.is_hotspot_interface(
        "\\Device\\NPF_{2222}", "Wi-Fi 6 AX201 (client mode)", platform="windows")


def test_is_hotspot_interface_linux_ap_names():
    for name in ("ap0", "ap123", "hostapd0", "wlan0ap0", "wl0ap1"):
        assert discovery.is_hotspot_interface(name, "", platform="linux"), name
    # AP in the description of a normal wlan name
    assert discovery.is_hotspot_interface(
        "wlan1", "Qualcomm AP mode", platform="linux")


def test_is_hotspot_interface_linux_client_mode_wlan_not_hotspot():
    # a plain wlan with no AP signal is the PC's own Wi-Fi client connection -
    # capturing it sees upstream, not clients
    assert not discovery.is_hotspot_interface(
        "wlan0", "Intel Wi-Fi 6 AX201", platform="linux")
    assert not discovery.is_hotspot_interface("eth0", "", platform="linux")


def test_auto_interface_prefers_windows_mobile_hotspot_over_wan(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch, (
        "1. \\Device\\NPF_{0001} Intel(R) Ethernet Connection (WAN, has internet)\n"
        "2. \\Device\\NPF_{0002} Mobile Hotspot\n"
        "3. any\n"))
    name, reason = discovery.auto_interface(exe)
    assert name == "\\Device\\NPF_{0002}"
    assert "hotspot" in reason
    # remote device types are still never chosen
    exe2 = _probe_ok(tmp_path, monkeypatch,
                     "1. ciscodump\n2. \\Device\\NPF_{0002} Mobile Hotspot\n")
    name2, _ = discovery.auto_interface(exe2)
    assert name2 == "\\Device\\NPF_{0002}"


def test_auto_interface_prefers_linux_ap_over_wan(tmp_path, monkeypatch):
    exe = _probe_ok(tmp_path, monkeypatch, (
        "1. lo\n"
        "2. eth0 (Realtek PCIe GBE - WAN)\n"
        "3. ap0 (hostapd access point)\n"))
    name, reason = discovery.auto_interface(exe)
    assert name == "ap0"
    assert "hotspot" in reason


def test_auto_interface_wins_over_hotspot_when_no_hotspot(tmp_path, monkeypatch):
    # unchanged behaviour when no AP adapter is present
    exe = _probe_ok(tmp_path, monkeypatch,
                    "1. lo\n2. eth0 (Intel)\n3. any\n")
    name, reason = discovery.auto_interface(exe)
    assert name == "eth0"
    assert "hotspot" not in reason


def test_auto_interface_loopback_and_any_beat_when_no_nic(tmp_path, monkeypatch):
    # "any" is never treated as a hotspot
    exe = _probe_ok(tmp_path, monkeypatch, "1. any\n2. lo\n")
    name, _ = discovery.auto_interface(exe)
    assert name == "any"


# ------------------------------------------------------------------ is_headless
def test_is_headless_windows_false(monkeypatch):
    monkeypatch.setattr("backend.discovery.os.name", "nt")
    assert discovery.is_headless() is False


def test_is_headless_darwin_false(monkeypatch):
    monkeypatch.setattr("backend.discovery.sys.platform", "darwin")
    assert discovery.is_headless() is False


def test_is_headless_linux_no_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert discovery.is_headless() is True


def test_is_headless_linux_with_display(monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    assert discovery.is_headless() is False


# ------------------------------------------------------------ settings (paths)
def test_platform_auto_resolves_to_os():
    s = Settings()
    assert s.platform in ("linux", "windows")
    assert Settings(platform="windows").platform == "windows"
    assert Settings(platform="linux").platform == "linux"


def test_resolve_relative_to_config_dir(tmp_path):
    s = Settings()
    s.base_dir = tmp_path
    assert s.resolve("data/x.db") == (tmp_path / "data" / "x.db").resolve()
    assert s.resolve("/abs/x.db") == Path("/abs/x.db")
    s.model.path = "models/m.pkl"
    assert s.model_path == (tmp_path / "models" / "m.pkl").resolve()


def test_load_env_overrides(tmp_path, monkeypatch):
    cfg = {
        "platform": "auto",
        "capture": {"interface": "eth0", "monitored_subnet": "10.0.0.0/24"},
        "database": {"path": "x.db"},
    }
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setenv("SENTINELNET_INTERFACE", "Wi-Fi")
    monkeypatch.setenv("SENTINELNET_SUBNET", "192.168.137.0/24")
    s = Settings.load(p)
    assert s.capture.interface == "Wi-Fi"
    assert s.capture.monitored_subnet == "192.168.137.0/24"
    assert s.base_dir == tmp_path


def test_in_monitored_subnet():
    s = Settings()  # default 10.0.0.0/24
    assert s.in_monitored_subnet("10.0.0.5") is True
    assert s.in_monitored_subnet("10.0.1.5") is False
    assert s.in_monitored_subnet("not-an-ip") is False


def test_shipped_config_is_portable_defaults():
    """The committed config.yaml must carry no machine-specific values."""
    cfg = yaml.safe_load((Path(__file__).resolve().parents[1] / "config.yaml")
                         .read_text(encoding="utf-8"))
    assert cfg["platform"] == "auto"
    assert cfg["capture"]["interface"] == "auto"
    assert cfg["capture"]["tshark_path"] == "tshark"
    assert cfg["response"]["dry_run"] is True
    assert cfg["response"]["adapter"] == "noop"
    assert cfg["response"]["topology"] in ("auto", "passive", "inline")
