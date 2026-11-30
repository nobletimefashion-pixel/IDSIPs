"""Response adapters: command shape, dry-run safety, state file, topology
honesty (inline_effective), residual/cleanup, and the policy's ADVISORY-ONLY
audit note for a LIVE adapter that cannot actually cut the client off."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from backend.db import Database
from backend.detector.base import Detection
from backend.health import HealthMonitor
from backend.policy import PolicyEngine
from backend.response.base import (
    IPTABLES_COMMENT,
    RULE_PREFIX,
    ResponseError,
    build_adapter,
    validate_ip,
)
from backend.response.linux_nft import LinuxNftAdapter
from backend.response.noop_dry_run import NoopAdapter
from backend.response.windows_firewall import WindowsFirewallAdapter
from backend.sensors.flow_aggregator import ClosedFlow


def flow(src: str, ts: float, dst: str = "93.184.216.34") -> ClosedFlow:
    return ClosedFlow(features={}, src_ip=src, dst_ip=dst, src_port=40000,
                      dst_port=443, proto="TCP", start_ts=ts, end_ts=ts,
                      bytes=100, packets=1)


def det(score: float) -> Detection:
    return Detection(attack_score=score, predicted_class="Port scan",
                     detector="test")


class Recorder:
    """Stand-in for run_cmd: records every arg list, returns canned results."""

    def __init__(self, ok: bool = True, msg: str = "ok",
                 fail_on: str | None = None):
        self.calls: list[list[str]] = []
        self.ok = ok
        self.msg = msg
        # when set: any call whose args contain this substring fails
        self.fail_on = fail_on

    def __call__(self, args: list[str]) -> tuple[bool, str]:
        self.calls.append(list(args))
        if self.fail_on is not None and any(self.fail_on in a for a in args):
            return False, "simulated failure"
        return self.ok, self.msg

    def where(self, *needles: str) -> list[list[str]]:
        """Calls containing ALL needles."""
        return [c for c in self.calls if all(n in c for n in needles)]


# ------------------------------------------------------------------- validate
def test_validate_ip_accepts_valid():
    assert validate_ip("192.0.2.10") == "192.0.2.10"
    assert validate_ip("10.0.0.5") == "10.0.0.5"


@pytest.mark.parametrize("bad", [
    "1.2.3.4; rm -rf /",
    "1.2.3.4 -j DROP",
    "192.0.2.999",
    "a b c",
    "",
    "1.2.3.4|echo pwn",
])
def test_validate_ip_rejects_injection(bad: str):
    with pytest.raises(ResponseError):
        validate_ip(bad)


# ------------------------------------------------- run_cmd returns real stdout
def test_run_cmd_success_returns_actual_output(monkeypatch):
    """run_cmd must surface the command's stdout on success - the residual
    probes (`iptables -S`) and the Windows gateway probe (`netsh`) PARSE it.
    Returning a hard-coded "ok" (the old behaviour) silently makes every
    output-parsing caller see the literal string 'ok' and report clean."""
    import subprocess as _sp
    from backend.response import base

    class FakeProc:
        returncode = 0
        stdout = "-A INPUT -s 192.0.2.77/32 -m comment --comment sentinelnet -j DROP\n"
        stderr = ""

    monkeypatch.setattr(
        "backend.response.base.subprocess.run",
        lambda *a, **k: FakeProc(),
    )
    ok, out = base.run_cmd(["iptables", "-S", "INPUT"])
    assert ok is True
    assert "192.0.2.77" in out, "success output must be the real stdout"
    assert out != "ok", "must not mask stdout with a constant"


def test_local_ipv4_addresses_parses_ip_addr_output(tmp_path, monkeypatch):
    """The gateway check depends on this: parse `ip -4 -o addr show` lines
    (and the netsh/ipconfig fallback) into a bare-IP set."""
    from backend.response import linux_nft as L

    ipout = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "    valid_lft forever preferred_lft forever\n"
        "2: eth0    inet 172.20.10.5/24 brd 172.20.10.255 scope global eth0\n"
        "    valid_lft forever preferred_lft forever\n"
        "3: wlan0    inet 192.168.137.1/24 brd 192.168.137.255 scope global wlan0\n"
    )

    def fake_run_cmd(args):
        if args[:2] == ["ip", "-4"]:
            return True, ipout
        return False, "ipconfig not available"

    monkeypatch.setattr(L, "run_cmd", fake_run_cmd)
    L._ADDR_CACHE[0] = 0.0  # bust the 30s probe cache
    addrs = L.local_ipv4_addresses()
    assert addrs == {"127.0.0.1", "172.20.10.5", "192.168.137.1"}
    holds, mine = L._holds_subnet("192.168.137.0/24")
    assert holds is True and mine == ["192.168.137.1"]
    holds2, mine2 = L._holds_subnet("192.168.47.0/24")
    assert holds2 is False and mine2 == []


# -------------------------------------------------------------- dry-run safety
def test_linux_dry_run_never_calls_run_cmd(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    a = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    ok, detail = a.isolate("192.0.2.10")
    assert ok and "dry-run" in detail
    ok, detail = a.release("192.0.2.10")
    assert ok
    assert rec.calls == []          # zero subprocess activity


def test_windows_dry_run_never_calls_run_cmd(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.windows_firewall.run_cmd", rec)
    a = WindowsFirewallAdapter(dry_run=True, state_dir=tmp_path)
    ok, _ = a.isolate("192.0.2.10")
    ok, _ = a.release("192.0.2.10")
    assert ok
    assert rec.calls == []


def test_invalid_ip_never_reaches_firewall(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    with pytest.raises(ResponseError):
        a.isolate("1.2.3.4; reboot")
    assert rec.calls == []


# ------------------------------------------------------- iptables arg shape
def test_linux_isolate_exact_iptables_shape(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled",
                        lambda: False)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.isolate("192.0.2.10")
    assert ok
    assert "host-only" in detail

    for table, flag, ip in (("INPUT", "-s", "192.0.2.10"),
                            ("FORWARD", "-s", "192.0.2.10"),
                            ("OUTPUT", "-d", "192.0.2.10")):
        expected = ["iptables", "-I", table, "1", flag, ip,
                    "-m", "comment", "--comment", IPTABLES_COMMENT,
                    "-j", "DROP"]
        assert expected in rec.calls, f"missing exact {table} rule"
    # nothing else was run
    assert len(rec.calls) == 3


def test_linux_rollback_when_forward_fails(tmp_path, monkeypatch):
    rec = Recorder(fail_on="FORWARD")
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.isolate("192.0.2.11")
    assert ok is False
    assert "failed to block" in detail
    # rollback: every table gets a -D after the failure
    assert len(rec.where("-D")) == 3
    # isolation state must NOT record a half-applied block
    state_file = tmp_path / "isolation_state.json"
    if state_file.exists():
        ips = json.loads(state_file.read_text(encoding="utf-8"))["isolated"]
        assert "192.0.2.11" not in ips


def test_linux_release_removes_tagged_copies(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.release("192.0.2.12")
    assert ok
    # 3 tables x up to 5 removal attempts (stops when the canned call 'fails')
    deletes = [c for c in rec.calls if "-D" in c]
    verifies = [c for c in rec.calls if "-S" in c]
    assert deletes, "release must delete the tagged rules"
    assert all(IPTABLES_COMMENT in c for c in deletes)
    # deletion is by SPEC (no position number) - iptables-nft rejects
    # `iptables -D <chain> 1 -s <ip>` - and release verifies via -S
    for c in deletes:
        table = c[c.index("-D") - 1]
        assert str(1) not in c, "must not delete by position"
    assert verifies, "release must verify the rules are gone (-S)"
    assert "verified" in detail


def test_windows_isolate_netsh_shape_and_rule_names(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.windows_firewall.run_cmd", rec)
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.isolate("192.0.2.13")
    assert ok and "in/out" in detail
    for direction in ("in", "out"):
        expected = ["netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={RULE_PREFIX}192.0.2.13",
                    f"dir={direction}", "action=block", "remoteip=192.0.2.13"]
        assert expected in rec.calls
    assert len(rec.calls) == 2


def test_windows_release_deletes_by_name(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.windows_firewall.run_cmd", rec)
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    ok, _ = a.release("192.0.2.14")
    assert ok
    assert rec.calls == [["netsh", "advfirewall", "firewall", "delete", "rule",
                          f"name={RULE_PREFIX}192.0.2.14"]]


# ------------------------------------------------------------------ state file
def test_state_file_roundtrip_and_crash_recovery(tmp_path):
    a1 = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    a1._record_isolation("192.0.2.21")
    a1._record_isolation("192.0.2.22")
    state = tmp_path / "isolation_state.json"
    assert state.exists()
    stored = json.loads(state.read_text(encoding="utf-8"))["isolated"]
    assert stored == ["192.0.2.21", "192.0.2.22"]

    # a NEW adapter (process restart) with the same state dir recovers them;
    # in dry-run mode residual_rules() reads the state file
    a2 = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    assert a2.residual_rules() == stored
    a2._forget_isolation("192.0.2.21")
    a3 = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    assert a3.residual_rules() == ["192.0.2.22"]


def test_state_file_corrupt_is_empty_not_a_crash(tmp_path):
    (tmp_path / "isolation_state.json").write_text("{not json", encoding="utf-8")
    a = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    assert a.residual_rules() == []


def test_dry_run_residual_from_state_and_cleanup_clears(tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", rec)
    a = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    a._record_isolation("192.0.2.31")
    assert a.residual_rules() == ["192.0.2.31"]
    ok, detail = a.cleanup_all()
    assert ok and "state cleared" in detail
    assert a.residual_rules() == []
    assert rec.calls == []        # dry-run cleanup touches no firewall


def test_set_state_dir_repoints_state_file(tmp_path):
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path / "live")
    a._record_isolation("10.0.0.99")
    (tmp_path / "live" / "isolation_state.json").exists()

    sim_dir = tmp_path / "sim"
    a.set_state_dir(sim_dir)
    assert a._state_file == sim_dir / "isolation_state.json"
    a._record_isolation("192.0.2.40")
    # the sim state went to the sim dir, the live dir is untouched
    assert (sim_dir / "isolation_state.json").exists()
    live = json.loads((tmp_path / "live" / "isolation_state.json")
                      .read_text(encoding="utf-8"))["isolated"]
    assert live == ["10.0.0.99"]

    a.set_state_dir(None)
    assert a._state_file is None
    a._record_isolation("192.0.2.41")   # no-op without a state dir (no crash)


# ------------------------------------------------------------- inline_effective
def test_linux_inline_effective_by_topology(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled",
                        lambda: False)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    assert a.inline_effective("passive")[0] is False
    assert "advisory" in a.inline_effective("passive")[1]
    assert a.inline_effective("inline")[0] is True
    eff, note = a.inline_effective("auto")
    assert eff is False and "auto-detected passive" in note

    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled",
                        lambda: True)
    eff, note = a.inline_effective("auto")
    assert eff is True and "auto-detected inline" in note


def test_inline_effective_dry_run_always_false(tmp_path):
    a = LinuxNftAdapter(dry_run=True, state_dir=tmp_path)
    assert a.inline_effective("inline")[0] is False
    assert "dry-run" in a.inline_effective("inline")[1]


def test_windows_inline_effective(tmp_path, monkeypatch):
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    assert a.inline_effective("passive")[0] is False
    assert a.inline_effective("inline")[0] is True
    # auto without a monitored subnet: cannot verify gateway status
    eff, note = a.inline_effective("auto")
    assert eff is False
    assert "advisory" in note
    assert "set response.topology: inline" in note
    # auto WITH a subnet but no address probe possible (non-Windows CI):
    # honest advisory, never a fake "inline"
    monkeypatch.setattr(a, "_local_ipv4_addresses", lambda: None)
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.137.0/24")
    assert eff is False
    assert "advisory" in note


def test_windows_inline_effective_hotspot_gateway(tmp_path, monkeypatch):
    """Mobile Hotspot / ICS topology: the admin PC holds 192.168.137.1 in the
    monitored subnet, so `auto` must verify INLINE (inbound block cuts the
    hotspot clients off)."""
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    monkeypatch.setattr(
        a, "_local_ipv4_addresses",
        lambda: {"192.168.137.1", "172.20.10.5"})
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.137.0/24")
    assert eff is True
    assert "auto-detected inline" in note
    assert "192.168.137.1" in note


def test_windows_inline_effective_not_gateway_is_advisory(tmp_path, monkeypatch):
    """Phone-hosted hotspot: the clients are on 192.168.47.0/24 (the phone's
    subnet); this PC holds no address in it, so isolation is advisory even
    though `inline` was configured by guesswork - `auto` must say so."""
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    monkeypatch.setattr(
        a, "_local_ipv4_addresses", lambda: {"192.168.0.42", "127.0.0.1"})
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.47.0/24")
    assert eff is False
    assert "NOT the gateway" in note
    assert "advisory" in note


def test_windows_gateway_probe_invalid_subnet(tmp_path, monkeypatch):
    a = WindowsFirewallAdapter(dry_run=False, state_dir=tmp_path)
    monkeypatch.setattr(a, "_local_ipv4_addresses", lambda: {"192.168.137.1"})
    eff, note = a.inline_effective("auto", monitored_subnet="not-a-subnet")
    assert eff is False
    assert "invalid monitored_subnet" in note


def test_linux_inline_effective_hotspot_gateway(tmp_path, monkeypatch):
    """Linux Wi-Fi hotspot: ip_forward=1 AND the host holds the hotspot
    subnet's gateway address -> `auto` verifies INLINE."""
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled", lambda: True)
    monkeypatch.setattr(
        "backend.response.linux_nft.local_ipv4_addresses",
        lambda: {"192.168.137.1", "192.168.5.20"})
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.137.0/24")
    assert eff is True
    assert "auto-detected inline" in note
    assert "hotspot/NAT gateway" in note
    assert "192.168.137.1" in note


def test_linux_inline_effective_forwarding_but_not_gateway_is_advisory(
        tmp_path, monkeypatch):
    """Host forwards (ip_forward=1) but holds NO address in the monitored
    subnet -> the clients do not route through it (e.g. a phone-hosted
    hotspot) -> advisory, not a fake inline."""
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled", lambda: True)
    monkeypatch.setattr(
        "backend.response.linux_nft.local_ipv4_addresses",
        lambda: {"192.168.0.42"})
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.47.0/24")
    assert eff is False
    assert "advisory" in note
    assert "do not route through it" in note


def test_linux_inline_effective_gateway_but_not_forwarding_advisory(
        tmp_path, monkeypatch):
    """Host holds the client subnet's gateway address but ip_forward=0 -> the
    clients still cannot route through it; say exactly what to enable."""
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled", lambda: False)
    monkeypatch.setattr(
        "backend.response.linux_nft.local_ipv4_addresses",
        lambda: {"192.168.137.1"})
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    eff, note = a.inline_effective("auto", monitored_subnet="192.168.137.0/24")
    assert eff is False
    assert "advisory" in note
    assert "ip_forward=0" in note
    assert "MASQUERADE" in note


def test_linux_inline_effective_auto_without_subnet_unchanged(
        tmp_path, monkeypatch):
    """No monitored_subnet: behaviour stays as before (ip_forward only)."""
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled",
                        lambda: True)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    eff, note = a.inline_effective("auto")
    assert eff is True and "auto-detected inline" in note
    monkeypatch.setattr("backend.response.linux_nft.ip_forward_enabled",
                        lambda: False)
    eff, note = a.inline_effective("auto")
    assert eff is False and "auto-detected passive" in note


def test_noop_inline_effective_never_true(tmp_path):
    a = NoopAdapter(dry_run=False, state_dir=tmp_path)
    assert a.inline_effective("inline")[0] is False
    assert a.inline_effective("inline")[1]


# ------------------------------------------------------- residual + cleanup_all
def test_linux_residual_is_state_union_of_tagged(tmp_path, monkeypatch):
    rules = {"10.0.0.77"}

    def fake_run_cmd(args):
        if args[1] == "-S":
            lines = ["-P INPUT ACCEPT"]
            for ip in rules:
                lines.append(f"-A INPUT -s {ip} -m comment --comment sentinelnet -j DROP")
            return True, "\n".join(lines)
        if args[1] == "-D":
            for ip in list(rules):
                if ip in args:
                    rules.discard(ip)
        return True, "ok"

    monkeypatch.setattr("backend.response.linux_nft.run_cmd", fake_run_cmd)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    a._record_isolation("192.0.2.50")   # state-only (not visible in -S)
    assert a.residual_rules() == sorted(["10.0.0.77", "192.0.2.50"])

    ok, detail = a.cleanup_all()
    assert ok
    assert a.residual_rules() == []
    # the state file is reset to an empty list, not left with the old IPs
    stored = json.loads((tmp_path / "isolation_state.json")
                        .read_text(encoding="utf-8"))["isolated"]
    assert stored == []


def test_linux_cleanup_no_rules_is_honest(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.response.linux_nft.run_cmd",
                        lambda args: (False, "cannot list rules"))
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    a._record_isolation("192.0.2.51")
    ok, detail = a.cleanup_all()
    assert ok and detail
    assert a.residual_rules() == []


def test_linux_residual_strips_kernel_slash32_normalization(tmp_path, monkeypatch):
    """The kernel rewrites `-s <ip>` to `-s <ip>/32` in `iptables -S` output.
    Residual detection must strip the mask or it misses every real rule and
    `cleanup_all`/`residual_rules` falsely report clean."""
    rules = {"192.168.137.10"}

    def fake_run_cmd(args):
        if args[1] == "-S":
            lines = ["-P INPUT ACCEPT"]
            if "192.168.137.10" in rules:
                lines += [
                    "-A INPUT -s 192.168.137.10/32 -m comment --comment sentinelnet -j DROP",
                    "-A FORWARD -s 192.168.137.10/32 -m comment --comment sentinelnet -j DROP",
                ]
            return True, "\n".join(lines)
        if args[1] == "-D":
            rules.discard("192.168.137.10")
            return True, "ok"
        return True, "ok"

    monkeypatch.setattr("backend.response.linux_nft.run_cmd", fake_run_cmd)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    # the bare IP must be found even though -S shows the /32 form
    assert a.residual_rules() == ["192.168.137.10"]
    ok, detail = a.cleanup_all()
    assert ok
    assert a.residual_rules() == []


def test_linux_release_verifies_rules_are_gone(tmp_path, monkeypatch):
    """release() must NOT report success if a tagged rule survives. A stale
    release would leave the host isolated forever with no signal - the lab
    caught exactly this on the nftables backend, where a positional `-D` is
    rejected and every delete was a silent no-op."""
    calls = {"n": 0}

    def fake_run_cmd(args):
        if args[1] == "-S":
            # the rule is STILL present after the delete attempts
            return True, ("-A INPUT -s 192.0.2.60/32 -m comment "
                          "--comment sentinelnet -j DROP")
        if args[1] == "-D":
            calls["n"] += 1
            return True, "ok"   # deletes look fine...
        return True, "ok"

    monkeypatch.setattr("backend.response.linux_nft.run_cmd", fake_run_cmd)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.release("192.0.2.60")
    assert not ok, "must not report success while a rule remains"
    assert "FAILED" in detail
    assert calls["n"] >= 1, "delete attempts must have been made"


def test_linux_release_is_honest_when_clean(tmp_path, monkeypatch):
    def fake_run_cmd(args):
        if args[1] == "-S":
            return True, "-P INPUT ACCEPT"   # nothing left
        return True, "ok"

    monkeypatch.setattr("backend.response.linux_nft.run_cmd", fake_run_cmd)
    a = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    ok, detail = a.release("192.0.2.61")
    assert ok and "verified" in detail


# ------------------------------------------------------- policy advisory note
def _run_high(settings, db, adapter, ip: str, n: int):
    pol = PolicyEngine(settings, db, adapter)
    now = time.time()
    inc = None
    for i in range(n):
        inc = pol.evaluate(flow(ip, now + i), det(0.9))
    return pol, inc


def test_live_passive_audit_is_advisory_only(settings, db, tmp_path, monkeypatch):
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", Recorder())
    settings.response.dry_run = False
    settings.response.topology = "passive"
    adapter = build_adapter("linux_nft", dry_run=False,
                            state_dir=tmp_path / "iso")
    _, inc = _run_high(settings, db, adapter, "10.0.0.71",
                       settings.policy.min_flagged_flows)
    assert inc["status"] == "isolated"
    assert inc["inline_effective"] is False
    assert inc["topology_note"]
    audit = db.query_one(
        "SELECT * FROM actions_audit WHERE ip=? AND action='isolate' "
        "ORDER BY id DESC LIMIT 1", ("10.0.0.71",))
    assert "ADVISORY ONLY" in audit["detail"]
    assert audit["dry_run"] == 0


def test_live_inline_has_no_advisory_suffix(settings, db, tmp_path, monkeypatch):
    monkeypatch.setattr("backend.response.linux_nft.run_cmd", Recorder())
    settings.response.dry_run = False
    settings.response.topology = "inline"
    adapter = build_adapter("linux_nft", dry_run=False,
                            state_dir=tmp_path / "iso")
    _, inc = _run_high(settings, db, adapter, "10.0.0.72",
                       settings.policy.min_flagged_flows)
    assert inc["status"] == "isolated"
    assert inc["inline_effective"] is True
    audit = db.query_one(
        "SELECT * FROM actions_audit WHERE ip=? AND action='isolate' "
        "ORDER BY id DESC LIMIT 1", ("10.0.0.72",))
    assert "ADVISORY ONLY" not in audit["detail"]


def test_dry_run_has_no_advisory_suffix(settings, db, tmp_path):
    settings.response.dry_run = True
    settings.response.topology = "passive"
    adapter = build_adapter("noop", dry_run=True, state_dir=tmp_path / "iso")
    _, inc = _run_high(settings, db, adapter, "10.0.0.73",
                       settings.policy.min_flagged_flows)
    assert inc["status"] == "isolated"
    audit = db.query_one(
        "SELECT * FROM actions_audit WHERE ip=? AND action='isolate' "
        "ORDER BY id DESC LIMIT 1", ("10.0.0.73",))
    assert "ADVISORY ONLY" not in audit["detail"]
    assert audit["dry_run"] == 1


# ------------------------------------------------------- health response comp
class _FakeDetector:
    def status(self):
        return ("ok", "fake detector")


def test_health_response_degraded_when_live_advisory(settings, db, tmp_path):
    settings.response.dry_run = False
    settings.response.topology = "passive"
    adapter = LinuxNftAdapter(dry_run=False, state_dir=tmp_path)
    # demo mode keeps tshark/suricata components 'ok' so the RESPONSE
    # component is what drives the overall status here
    hm = HealthMonitor(settings, db, _FakeDetector(), "demo", adapter=adapter)
    comp = hm.components()["response"]
    assert comp["status"] == "degraded"
    assert "ADVISORY ONLY" in comp["reason"]
    assert comp["inline_effective"] is False
    assert comp["topology"] == "passive"
    # a degraded component must drag the overall status down
    assert hm.snapshot()["status"] == "degraded"


def test_health_response_ok_when_dry_run(settings, db, tmp_path):
    settings.response.dry_run = True
    settings.response.topology = "auto"
    adapter = NoopAdapter(dry_run=True, state_dir=tmp_path)
    hm = HealthMonitor(settings, db, _FakeDetector(), "demo", adapter=adapter)
    comp = hm.components()["response"]
    assert comp["status"] == "ok"
    assert hm.snapshot()["status"] == "ok"
    assert comp["inline_effective"] is False
    assert "ADVISORY ONLY" not in comp["reason"]
