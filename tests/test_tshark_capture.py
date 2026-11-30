"""tshark argument-building: capture-filter placement + Wireshark field renames.

Regression tests for two real bugs the fake-client lab (lab/fake_client_lab.py)
exposed against tshark 4.7.2:
  * ``-f <capture_filter>`` is only valid on a live interface. tshark rejects
    it together with ``-r`` ("Only read filters, not capture filters, can be
    specified when reading a capture file") and exits 1 - which would replay
    ZERO packets in --pcap mode.
  * Wireshark 4.2+ renamed ``dns.qname`` -> ``dns.qry.name``. tshark exits 1
    when ANY requested field is unknown, so one stale name silently breaks the
    ENTIRE live capture. build_args must pick the name the binary actually
    knows (via discovery.tshark_field_support, a `tshark -G fields` probe).
"""
from __future__ import annotations

from backend.sensors import tshark_capture


def _args(mode="live", pcap="cap.pcap"):
    if mode == "live":
        return tshark_capture.build_args("tshark", "eth0", "tcp or udp")
    return tshark_capture.build_args("tshark", "", "tcp or udp", pcap_file=pcap)


def test_live_mode_uses_capture_filter():
    args = _args("live")
    i_f = args.index("-f")
    assert args[i_f + 1] == "tcp or udp"
    assert "-i" in args and "eth0" in args
    assert "-r" not in args


def test_pcap_mode_never_passes_capture_filter():
    args = _args("pcap")
    assert "-f" not in args, "tshark -r rejects capture filters (exit 1, 0 packets)"
    assert "-r" in args and "cap.pcap" in args


def test_live_mode_uses_new_dns_field_name_when_binary_lacks_old(
        monkeypatch):
    monkeypatch.setattr(
        "backend.sensors.tshark_capture.discovery.tshark_field_support",
        lambda t: {"ip.src", "dns.qry.name"},  # Wireshark 4.2+
    )
    args = _args("live")
    assert "dns.qry.name" in args
    assert "dns.qname" not in args


def test_live_mode_keeps_old_dns_field_name_when_binary_has_it(
        monkeypatch):
    monkeypatch.setattr(
        "backend.sensors.tshark_capture.discovery.tshark_field_support",
        lambda t: {"ip.src", "dns.qname"},  # Wireshark < 4.2
    )
    args = _args("live")
    assert "dns.qname" in args
    assert "dns.qry.name" not in args


def test_dns_field_position_is_stable(monkeypatch):
    """The parser's column indices depend on the DNS field staying at slot 15
    (0-based) - only the NAME may change across tshark versions."""
    monkeypatch.setattr(
        "backend.sensors.tshark_capture.discovery.tshark_field_support",
        lambda t: {"dns.qry.name"},
    )
    args = _args("live")
    field_args = args[args.index("-e"):]
    # every field is "-e <name>": the DNS one is the 16th field
    dns_pos = field_args.index("-e", field_args.index("dns.qry.name") - 1)
    n_fields_before = field_args[:dns_pos].count("-e")
    assert n_fields_before == 15, "DNS field must stay at column 15"


def test_field_probe_failure_keeps_historical_default(monkeypatch):
    """When `tshark -G fields` fails (very old tshark), fall back to the
    historical dns.qname so behavior is unchanged."""
    monkeypatch.setattr(
        "backend.sensors.tshark_capture.discovery.tshark_field_support",
        lambda t: None,
    )
    args = _args("live")
    assert "dns.qname" in args
    assert "dns.qry.name" not in args


def test_parse_line_still_reads_dns_column(monkeypatch):
    """End-to-end: a tshark 4.2+ stdout row (dns column filled via
    dns.qry.name, same slot 15) must still parse to the same Packet."""
    fields = ["1795000000.123456000", "192.168.137.10", "10.0.0.1", "", "",
              "17", "", "", "33333", "53", "76", "", "",
              "aa:bb:cc:dd:ee:ff", "", "news.example.com", "", ""]
    row = ",".join(fields)
    pkt = tshark_capture.parse_line(row)
    assert pkt is not None
    assert pkt.domain == "news.example.com"
    assert pkt.domain_src == "dns"
    assert pkt.mac == "aa:bb:cc:dd:ee:ff"
    assert pkt.src == "192.168.137.10" and pkt.dport == 53



# ---------------------------------------------------------------------------
# Permanent dumpcap permission failures must stop the restart loop (a real
# user hit this: `-i auto` captured nothing and tshark was re-spawned every
# few seconds forever because tshark exits 0 after "Couldn't run dumpcap").
# ---------------------------------------------------------------------------
def test_permission_denied_detection():
    from backend import discovery

    assert discovery._permission_denied(
        "tshark: Couldn't run dumpcap in child process: Permission denied")
    assert discovery._permission_denied("dumpcap: not allowed")
    assert discovery._permission_denied("cap_net_raw not permitted")
    assert not discovery._permission_denied("tshark: something else broke")


def test_capture_permission_fix_mentions_wireshark_group():
    import os

    from backend import discovery

    fix = discovery.capture_permission_fix()
    if os.name == "nt":
        assert "Npcap" in fix
    else:
        assert "wireshark" in fix and "usermod" in fix


class _FakeProc:
    def __init__(self, stdout_text, stderr_text, rc=0):
        import io

        self.stdout = io.StringIO(stdout_text)
        self.stderr = io.StringIO(stderr_text)
        self.returncode = rc

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        pass

    def kill(self):
        pass


def _run_capture(monkeypatch, proc_factory):
    """Run TsharkCapture.run() with spawns recorded and no real sleeping."""
    from backend.sensors import tshark_capture

    spawns = []

    def _fake_popen(args, **kwargs):
        spawns.append(args)
        return proc_factory(len(spawns))

    monkeypatch.setattr(tshark_capture, "build_args",
                        lambda *a, **k: ["tshark", "-i", "auto"])
    monkeypatch.setattr(tshark_capture.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(tshark_capture.time, "sleep", lambda *_: None)

    cap = tshark_capture.TsharkCapture("tshark", "auto", "tcp or udp",
                                       on_packet=lambda p: None)
    cap.run()
    return cap, spawns


def test_live_capture_stops_on_permission_error(monkeypatch):
    """A permission failure must be reported once and never retried."""
    cap, spawns = _run_capture(
        monkeypatch,
        lambda n: _FakeProc(
            "", "tshark: Couldn't run dumpcap in child process: Permission denied\n"),
    )

    assert len(spawns) == 1, "must not respawn tshark after a permission error"
    assert cap.finished is False
    assert cap.last_error and "cannot capture" in cap.last_error
    st, reason = cap.status("live")
    assert st == "down"
    assert "wireshark" in reason or "Npcap" in reason


def test_live_capture_retries_on_transient_exit(monkeypatch):
    """A non-permission failure still retries (behaviour unchanged)."""
    holder = {}

    def _proc(n):
        if n >= 2:
            holder["cap"]._stop.set()
        return _FakeProc("", "tshark: interface went away\n", rc=2)

    from backend.sensors import tshark_capture

    cap = tshark_capture.TsharkCapture("tshark", "eth0", "tcp or udp",
                                       on_packet=lambda p: None)
    holder["cap"] = cap

    spawns = []

    def _fake_popen(args, **kwargs):
        spawns.append(args)
        return _proc(len(spawns))

    monkeypatch.setattr(tshark_capture, "build_args",
                        lambda *a, **k: ["tshark", "-i", "eth0"])
    monkeypatch.setattr(tshark_capture.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(tshark_capture.time, "sleep", lambda *_: None)

    cap.run()
    assert len(spawns) >= 2, "transient failures must still retry"
