"""tshark line parsing (MAC / domain telemetry fields) and the DomainTracker:
throttling, MAC learning scoped to the monitored subnet, Suricata DNS events."""
from __future__ import annotations

import time

import pytest

from backend.domains import DomainTracker
from backend.sensors.tshark_capture import Packet, parse_line


# ------------------------------------------------------------------ parse_line
def _line(**kw) -> str:
    """Build one full 18-field tshark line (FIELDS order, index 0-17)."""
    base = {
        "ts": "1000.0", "src": "10.0.0.50", "dst": "93.184.216.34",
        "v6src": "", "v6dst": "", "proto": "6",
        "tsport": "51000", "tdport": "80", "usport": "", "udport": "",
        "len": "300", "flags": "0x08", "win": "64240",
        "mac": "", "wlan": "", "dns": "", "sni": "", "host": "",
    }
    base.update(kw)
    return ",".join([base["ts"], base["src"], base["dst"], base["v6src"],
                     base["v6dst"], base["proto"], base["tsport"], base["tdport"],
                     base["usport"], base["udport"], base["len"], base["flags"],
                     base["win"], base["mac"], base["wlan"], base["dns"],
                     base["sni"], base["host"]])


def test_parse_basic_tcp():
    p = parse_line(_line())
    assert p is not None
    assert (p.ts, p.src, p.dst) == (1000.0, "10.0.0.50", "93.184.216.34")
    assert p.proto == "TCP"
    assert (p.sport, p.dport) == (51000, 80)
    assert p.length == 300
    assert p.tcp_flags == 0x08
    assert p.window == 64240


def test_parse_mac_from_eth_src():
    p = parse_line(_line(mac="AA:BB:CC:DD:EE:FF"))
    assert p.mac == "AA:BB:CC:DD:EE:FF"


def test_parse_mac_from_wlan_sa():
    p = parse_line(_line(wlan="11:22:33:44:55:66"))
    assert p.mac == "11:22:33:44:55:66"
    # eth.src wins when both are present (checked first)
    p2 = parse_line(_line(mac="AA:BB:CC:DD:EE:FF", wlan="11:22:33:44:55:66"))
    assert p2.mac == "AA:BB:CC:DD:EE:FF"


def test_parse_domain_dns_qname():
    p = parse_line(_line(proto="17", tsport="", tdport="", usport="53000",
                         udport="53", dns="WWW.EXAMPLE.COM."))
    assert p.domain == "www.example.com"
    assert p.domain_src == "dns"
    assert p.proto == "UDP"
    assert (p.sport, p.dport) == (53000, 53)


def test_parse_domain_sni():
    p = parse_line(_line(proto="6", tdport="443", sni="api.github.com"))
    assert p.domain == "api.github.com"
    assert p.domain_src == "sni"


def test_parse_domain_http_host_with_port():
    p = parse_line(_line(host="Shop.Example.Org:8080"))
    assert p.domain == "shop.example.org"
    assert p.domain_src == "http"


def test_parse_domain_precedence_dns_over_sni_over_http():
    p = parse_line(_line(dns="a.com", sni="b.com", host="c.com"))
    assert (p.domain, p.domain_src) == ("a.com", "dns")
    p = parse_line(_line(sni="b.com", host="c.com"))
    assert (p.domain, p.domain_src) == ("b.com", "sni")
    p = parse_line(_line(host="c.com"))
    assert (p.domain, p.domain_src) == ("c.com", "http")


def test_parse_tcp_flags_and_window_hex():
    p = parse_line(_line(flags="0x12", win="65535"))
    assert p.tcp_flags == 0x12
    assert p.window == 65535


def test_parse_junk_lines_rejected():
    assert parse_line("") is None
    assert parse_line("   ") is None
    assert parse_line("tshark: capture listening on lo") is None
    assert parse_line("1,2,3") is None                       # too short
    assert parse_line(_line(ts="not-a-number")) is None      # bad ts
    assert parse_line(_line(src="", v6src="")) is None       # no source
    assert parse_line(_line(proto="xx")) is None             # bad proto
    # no telemetry fields at all (13 fields) - still a valid packet
    p = parse_line("1000.0,10.0.0.50,93.184.216.34,,,6,51000,80,,,300,0x08,64240")
    assert p is not None and p.mac == "" and p.domain == ""


# --------------------------------------------------------------- DomainTracker
def _pkt(src: str, domain: str = "", domain_src: str = "", mac: str = "") -> Packet:
    return Packet(ts=time.time(), src=src, dst="8.8.8.8", proto="UDP",
                  sport=53000, dport=53, length=60, tcp_flags=0, window=0,
                  mac=mac, domain=domain, domain_src=domain_src)


def test_tracker_records_domain_and_counts(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.50", domain="www.example.com", domain_src="dns"))
    assert tr.domains_seen == 1
    row = db.query_one("SELECT * FROM domains WHERE src_ip=?", ("10.0.0.50",))
    assert row["domain"] == "www.example.com"
    assert row["source"] == "dns"


def test_tracker_ignores_junk_domains(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.50", domain="not a domain", domain_src="dns"))
    tr.on_packet(_pkt("10.0.0.50", domain="a.b", domain_src="dns"))   # 1-char TLD
    tr.on_packet(_pkt("10.0.0.50", domain="", domain_src="dns"))
    assert tr.domains_seen == 0
    assert db.scalar("SELECT COUNT(*) FROM domains") == 0


def test_tracker_throttles_per_pair_for_60s(settings, db, monkeypatch):
    class Clock:
        now = 1_000_000.0
        def tick(self, dt: float) -> float:
            Clock.now += dt
            return Clock.now
    monkeypatch.setattr("backend.domains.time.time", lambda: Clock.now)
    clock = Clock()

    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.50", domain="a.example.com", domain_src="dns"))
    assert tr.domains_seen == 1                       # first write
    clock.tick(5)
    tr.on_packet(_pkt("10.0.0.50", domain="a.example.com", domain_src="dns"))
    assert tr.domains_seen == 1                       # 5s later: suppressed
    clock.tick(25)
    tr.on_packet(_pkt("10.0.0.50", domain="a.example.com", domain_src="dns"))
    assert tr.domains_seen == 1                       # 30s later: still suppressed
    clock.tick(31)
    tr.on_packet(_pkt("10.0.0.50", domain="a.example.com", domain_src="dns"))
    assert tr.domains_seen == 2                       # 61s later: written again

    # a DIFFERENT pair is not throttled by the first one
    tr.on_packet(_pkt("10.0.0.50", domain="b.example.com", domain_src="dns"))
    assert tr.domains_seen == 3
    assert db.scalar("SELECT COUNT(*) FROM domains WHERE domain='a.example.com'") == 2


def test_tracker_learns_mac_for_monitored_host(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.50", mac="AA:BB:CC:DD:EE:FF"))
    assert tr.macs_learned == 1
    row = db.query_one("SELECT * FROM hosts WHERE ip=?", ("10.0.0.50",))
    assert row is not None
    assert row["mac"] == "aa:bb:cc:dd:ee:ff"          # stored lowercase
    assert row["status"] == "active"

    # repeat: learned once, no second host row churn
    tr.on_packet(_pkt("10.0.0.50", mac="AA:BB:CC:DD:EE:FF"))
    assert tr.macs_learned == 1
    assert db.scalar("SELECT COUNT(*) FROM hosts WHERE ip=?", ("10.0.0.50",)) == 1


def test_tracker_does_not_learn_mac_outside_subnet(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("192.0.2.50", mac="AA:BB:CC:DD:EE:FF"))
    assert tr.macs_learned == 0
    assert db.query_one("SELECT * FROM hosts WHERE ip=?", ("192.0.2.50",)) is None


def test_tracker_rejects_malformed_mac(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.51", mac="zz:zz:zz:zz:zz:zz"))
    assert tr.macs_learned == 0
    assert db.query_one("SELECT * FROM hosts WHERE ip=?", ("10.0.0.51",)) is None


def test_tracker_fills_mac_on_existing_host_row(settings, db):
    db.upsert_host({"ip": "10.0.0.52", "hostname": None, "mac": None,
                    "user": None, "last_seen": time.time(), "risk": 0.0,
                    "flagged_flows": 0, "status": "active",
                    "isolated_until": None})
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.52", mac="AA:BB:CC:DD:EE:99"))
    assert db.query_one("SELECT mac FROM hosts WHERE ip=?",
                        ("10.0.0.52",))["mac"] == "aa:bb:cc:dd:ee:99"


def test_tracker_on_packet_without_signal_is_noop(settings, db):
    tr = DomainTracker(settings, db)
    tr.on_packet(_pkt("10.0.0.50"))
    assert tr.domains_seen == 0 and tr.macs_learned == 0
    assert db.scalar("SELECT COUNT(*) FROM domains") == 0
    assert db.scalar("SELECT COUNT(*) FROM hosts") == 0


# --------------------------------------------------------------- suricata dns
def test_on_suricata_dns_records_query(settings, db):
    tr = DomainTracker(settings, db)
    obj = {"event_type": "dns",
           "dns": {"query": "evil.example.com."},
           "src_ip": "10.0.0.60",
           "timestamp": "2026-01-01T00:00:00.000000+0000"}
    assert tr.on_suricata_dns(obj) is True
    assert tr.domains_seen == 1
    row = db.query_one("SELECT * FROM domains WHERE src_ip=?", ("10.0.0.60",))
    assert row["domain"] == "evil.example.com"
    assert row["source"] == "suricata"


def test_on_suricata_dns_ignores_non_dns_events(settings, db):
    tr = DomainTracker(settings, db)
    assert tr.on_suricata_dns({"event_type": "alert",
                               "src_ip": "10.0.0.60"}) is False
    assert tr.domains_seen == 0
    assert db.scalar("SELECT COUNT(*) FROM domains") == 0


def test_on_suricata_dns_flat_fields_and_junk_query(settings, db):
    tr = DomainTracker(settings, db)
    # older Suricata layout: flat dns_query field
    assert tr.on_suricata_dns({"event_type": "dns", "dns_query": "old.example.net",
                               "src_ip": "10.0.0.61"}) is True
    assert tr.domains_seen == 1
    # a dns event with a junk query is still "handled" (True) but not stored
    assert tr.on_suricata_dns({"event_type": "dns",
                               "dns": {"query": "not a domain"},
                               "src_ip": "10.0.0.61"}) is True
    assert tr.domains_seen == 1
    # missing source: handled, not stored
    assert tr.on_suricata_dns({"event_type": "dns",
                               "dns": {"query": "x.example.com"}}) is True
    assert tr.domains_seen == 1
