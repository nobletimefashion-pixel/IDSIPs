"""DomainBlocker: DNS sinkhole parsing/answers, blocklist matching, fallback."""
from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from backend.db import Database
from backend.response.base import build_adapter
from backend.response.domain_blocker import (DomainBlocker, build_blocked_response,
                                              parse_qname)


# ------------------------------------------------------------ dns wire format
def _query(name: str, qtype: int = 1, tid: int = 0x1234) -> bytes:
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    return q


def test_parse_qname_basic():
    data = _query("www.example.com", qtype=1)
    name, end, qtype = parse_qname(data)
    assert name == "www.example.com"
    assert qtype == 1
    assert end == len(data)


def test_parse_qname_aaaa():
    data = _query("a.example.com", qtype=28)
    _, _, qtype = parse_qname(data)
    assert qtype == 28


def test_parse_qname_rejects_junk():
    with pytest.raises(ValueError):
        parse_qname(b"\x00" * 5)
    with pytest.raises(ValueError):
        parse_qname(struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x40ab")  # truncated


def test_blocked_response_a_is_sinkhole():
    q = _query("bad.example.com", qtype=1, tid=0xBEEF)
    _, end, qtype = parse_qname(q)
    resp = build_blocked_response(q, end, qtype)
    assert resp[:2] == struct.pack("!H", 0xBEEF)          # same transaction id
    flags = struct.unpack("!H", resp[2:4])[0]
    assert flags & 0x8000                                  # QR = response
    assert flags & 0x000F == 0                             # NOERROR
    ancount = struct.unpack("!H", resp[6:8])[0]
    assert ancount == 1
    assert resp.endswith(socket.inet_aton("0.0.0.0"))


def test_blocked_response_aaaa_is_empty():
    q = _query("bad.example.com", qtype=28)
    _, end, qtype = parse_qname(q)
    resp = build_blocked_response(q, end, qtype)
    ancount = struct.unpack("!H", resp[6:8])[0]
    assert ancount == 0
    assert not resp.endswith(socket.inet_aton("0.0.0.0"))


# ------------------------------------------------------------- fixtures
@pytest.fixture
def bdb(tmp_path):
    d = Database(tmp_path / "dom.db")
    yield d
    d.close()


@pytest.fixture
def bsettings(settings):
    settings.domain_block.enabled = True
    settings.domain_block.dns_listen = "127.0.0.1"
    settings.domain_block.upstream = "127.0.0.1"
    return settings


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ------------------------------------------------------------- sinkhole I/O
def test_sinkhole_answers_blocked_and_forwards_others(bsettings, bdb):
    bdb.add_block("bad.example.com")
    adapter = build_adapter("noop", dry_run=True)
    blk = DomainBlocker(bsettings, bdb, adapter)

    port = _free_udp_port()
    upstream_port = _free_udp_port()

    # fake upstream: answers every query with A=1.2.3.4
    stop = threading.Event()
    upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream_sock.bind(("127.0.0.1", upstream_port))
    upstream_sock.settimeout(0.5)

    def _upstream():
        while not stop.is_set():
            try:
                data, addr = upstream_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            name, end, qtype = parse_qname(data)
            resp = data[:2] + struct.pack("!H", 0x8180) + struct.pack("!HHHH", 1, 1, 0, 0)
            resp += data[12:end]
            resp += struct.pack("!HHI", 0xC00C, 1, 1) + struct.pack("!H", 60) + struct.pack("!H", 4) + socket.inet_aton("1.2.3.4")
            upstream_sock.sendto(resp, addr)

    ut = threading.Thread(target=_upstream, daemon=True)
    ut.start()

    blk.start(port=port, upstream_port=upstream_port)
    try:
        assert blk.status()["status"] == "ok"
        assert blk.status()["mechanism"] == "dns-sinkhole"

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(3.0)
            # blocked (subdomain match too)
            c.sendto(_query("www.bad.example.com"), ("127.0.0.1", port))
            resp, _ = c.recvfrom(4096)
            assert resp.endswith(socket.inet_aton("0.0.0.0"))
            # not blocked -> forwarded upstream -> 1.2.3.4
            c.sendto(_query("ok.example.org"), ("127.0.0.1", port))
            resp, _ = c.recvfrom(4096)
            assert resp.endswith(socket.inet_aton("1.2.3.4"))
        time.sleep(0.1)
        assert blk.blocked_answers == 1
        assert blk.forwarded == 1
    finally:
        stop.set()
        blk.stop()
        upstream_sock.close()


def test_sinkhole_bind_failure_degrades_not_crashes(bsettings, bdb):
    # occupy a port, then try to bind the sinkhole on it
    blocker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker_sock.bind(("127.0.0.1", 0))
    port = blocker_sock.getsockname()[1]
    adapter = build_adapter("noop", dry_run=True)
    blk = DomainBlocker(bsettings, bdb, adapter)
    blk.start(port=port)          # must not raise
    st = blk.status()
    assert st["status"] == "degraded"
    assert "cannot bind" in st["reason"]
    assert st["mechanism"] == "dynamic-ip-block"
    blk.stop()
    blocker_sock.close()


def test_disabled_blocker_reports_disabled(settings, bdb):
    settings.domain_block.enabled = False
    adapter = build_adapter("noop", dry_run=True)
    blk = DomainBlocker(settings, bdb, adapter)
    blk.start()
    st = blk.status()
    assert st["status"] == "ok" and st["mechanism"] == "none"
    assert "disabled" in st["reason"]
    blk.stop()


# ------------------------------------------------------------- mechanism B
def test_on_packet_blocks_resolved_ips_only_as_fallback(bsettings, bdb, monkeypatch):
    bdb.add_block("evil.example.com", scope="10.0.0.50")
    calls = []

    class FakeAdapter:
        dry_run = False
        def block_dst(self, src, dst):
            calls.append((src, dst))
            return True, "ok"
        def unblock_dst(self, src, dst):
            calls.append(("un", src, dst))
            return True, "ok"

    blk = DomainBlocker(bsettings, bdb, FakeAdapter())
    # no sinkhole running -> mechanism B active
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_DGRAM, 6, "",
                                           ("93.184.216.34", 0))])

    class P:
        domain = "cdn.evil.example.com"     # subdomain of blocked domain
        src = "10.0.0.50"
    blk.on_packet(P())
    assert calls == [("10.0.0.50", "93.184.216.34")]
    assert blk.dst_blocks == 1
    # TTL expiry releases the rule
    assert blk.expire_dst_blocks(now=time.time() + 9999) == 1
    assert ("un", "10.0.0.50", "93.184.216.34") in calls


def test_on_packet_noop_in_dry_run(bsettings, bdb, monkeypatch):
    bdb.add_block("evil.example.com")
    adapter = build_adapter("noop", dry_run=True)
    blk = DomainBlocker(bsettings, bdb, adapter)

    def _boom(*a, **k):  # getaddrinfo must not even be called for real
        raise AssertionError("resolve should be skipped in dry-run")
    monkeypatch.setattr(socket, "getaddrinfo", _boom)

    class P:
        domain = "evil.example.com"
        src = "10.0.0.50"
    blk.on_packet(P())
    assert blk.dst_blocks == 0


def test_on_packet_skips_when_sinkhole_active(bsettings, bdb):
    bdb.add_block("evil.example.com")
    adapter = build_adapter("noop", dry_run=True)
    blk = DomainBlocker(bsettings, bdb, adapter)
    blk._sock = object()    # pretend the sinkhole is serving
    called = []

    class P:
        domain = "evil.example.com"
        src = "10.0.0.50"
    orig = blk.block_domain_ips
    blk.block_domain_ips = lambda *a: called.append(a) or orig(*a)
    blk.on_packet(P())
    assert called == []


# ------------------------------------------------------------- health wiring
def test_health_exposes_domain_block_component(bsettings, bdb):
    from backend.health import HealthMonitor

    class FakeDetector:
        def status(self):
            return "down", "no model in tests"

    hm = HealthMonitor(bsettings, bdb, FakeDetector(), "demo",
                       adapter=build_adapter("noop", True),
                       domain_blocker=None)
    assert "domain_block" not in hm.components()
    blk = DomainBlocker(bsettings, bdb, build_adapter("noop", True))
    blk.start(port=_free_udp_port(), upstream_port=_free_udp_port())
    hm.domain_blocker = blk
    try:
        comp = hm.components()["domain_block"]
        assert comp["status"] == "ok"
        assert comp["mechanism"] == "dns-sinkhole"
    finally:
        blk.stop()
