"""Suricata eve.json tailer: parsing, garbage tolerance, rotation safety."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from backend.sensors.suricata_tail import SuricataTailer, parse_alert


def line(obj: dict) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")


def alert_event(sig: str = "ET SCAN Nmap", ts: str = "2024-05-01T12:00:00.123456+0000") -> dict:
    return {
        "timestamp": ts,
        "event_type": "alert",
        "src_ip": "10.0.0.14", "src_port": 41000,
        "dest_ip": "10.0.0.20", "dest_port": 22,
        "alert": {"signature": sig, "severity": 2, "category": "attempted-recon"},
    }


def wait_until(cond, timeout: float = 5.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


# ------------------------------------------------------------------- parsing
def test_read_existing_skips_garbage_and_partial_lines(tmp_path: Path):
    p = tmp_path / "eve.json"
    p.write_bytes(
        b"not json at all\n"
        + line({"event_type": "alert", "timestamp": "2024-05-01T12:00:00+0000"})
        + b'{"event_type": "truncated"\n'
        + line({"event_type": "flow"})
        + b"\n"
    )
    seen: list[dict] = []
    tailer = SuricataTailer(p, seen.append)
    out = tailer.read_existing()
    assert [o["event_type"] for o in out] == ["alert", "flow"]
    # ...and the one-shot reader does not fire the callback
    assert seen == []


def test_parse_alert_maps_eve_fields():
    row = parse_alert(alert_event())
    assert row["src_ip"] == "10.0.0.14"
    assert row["dst_ip"] == "10.0.0.20"
    assert row["signature"] == "ET SCAN Nmap"
    assert row["severity"] == 2
    assert row["category"] == "attempted-recon"
    assert row["src_port"] == 41000 and row["dst_port"] == 22


def test_parse_alert_ignores_non_alert_events():
    assert parse_alert({"event_type": "flow"}) is None
    assert parse_alert({"event_type": "dns"}) is None


# ----------------------------------------------------------------- following
def test_follows_appended_events(tmp_path: Path):
    p = tmp_path / "eve.json"
    p.write_bytes(b"")
    got: list[dict] = []
    tailer = SuricataTailer(p, got.append, start_at_end=True, poll_s=0.05)
    tailer.start()
    try:
        assert wait_until(lambda: tailer.following), "tailer never opened the file"
        with open(p, "ab") as f:
            f.write(line(alert_event("one")))
            f.flush()
        assert wait_until(lambda: len(got) == 1), (
            f"timeout waiting for event; err={tailer.last_error!r} "
            f"events={tailer.events} running={tailer.running} size={p.stat().st_size}"
        )
        with open(p, "ab") as f:
            f.write(line({"event_type": "stats", "timestamp": "x"}))
            f.flush()
        assert wait_until(lambda: len(got) == 2)
        assert tailer.events == 2
        assert tailer.status("live")[0] == "ok"
    finally:
        tailer.stop()
        tailer._thread.join(timeout=3)


def test_survives_log_rotation(tmp_path: Path):
    """rename + fresh file (logrotate style) must not stall the tailer."""
    p = tmp_path / "eve.json"
    p.write_bytes(b"")
    got: list[dict] = []
    tailer = SuricataTailer(p, got.append, start_at_end=True, poll_s=0.05)
    tailer.start()
    try:
        assert wait_until(lambda: tailer.following), "tailer never opened the file"
        with open(p, "ab") as f:
            f.write(line(alert_event("before-rotate")))
            f.flush()
        assert wait_until(lambda: len(got) == 1), (
            f"timeout; err={tailer.last_error!r} events={tailer.events} "
            f"running={tailer.running}"
        )

        os.rename(p, tmp_path / "eve.json.1")      # rotate
        p.write_bytes(b"")                          # new empty file, new inode
        with open(p, "ab") as f:
            f.write(line(alert_event("after-rotate")))
            f.flush()
        assert wait_until(lambda: len(got) == 2), "did not pick up rotated file"
        assert got[1]["alert"]["signature"] == "after-rotate"

        # truncation in place (same inode, smaller size) is also handled:
        # the rewritten file must end up smaller than our read position,
        # exactly what logrotate's copytruncate does
        old_size = p.stat().st_size
        short = {"event_type": "alert", "alert": {"signature": "t"}}
        with open(p, "wb") as f:
            f.write(line(short))
        assert p.stat().st_size < old_size
        assert wait_until(lambda: len(got) == 3), "did not pick up truncated file"
    finally:
        tailer.stop()
        tailer._thread.join(timeout=3)


def test_missing_file_reports_down_until_it_appears(tmp_path: Path):
    p = tmp_path / "missing" / "eve.json"
    got: list[dict] = []
    tailer = SuricataTailer(p, got.append, start_at_end=True, poll_s=0.05,
                            stale_after_s=0.0)
    status, reason = tailer.status("live")
    assert status == "down" and "missing" in reason
    # demo mode must never claim a sensor problem
    assert SuricataTailer(p, got.append).status("demo")[0] == "ok"
