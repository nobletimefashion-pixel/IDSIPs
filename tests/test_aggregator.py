"""Aggregator: packets -> closed flows -> CICFlowMeter-style features."""
from __future__ import annotations

import pytest

from backend.sensors.flow_aggregator import FlowAggregator
from backend.sensors.tshark_capture import Packet


def pkt(ts, src, dst, proto="TCP", sport=40000, dport=443,
        length=100, flags=0x10, window=64240) -> Packet:
    return Packet(ts=ts, src=src, dst=dst, proto=proto, sport=sport,
                  dport=dport, length=length, tcp_flags=flags, window=window)


SYN, FIN, ACK, PSH = 0x02, 0x01, 0x10, 0x08


def test_two_direction_packets_merge_into_one_flow():
    agg = FlowAggregator()
    # forward SYN + payload + FIN, one backward ACK - reversed tuple must match
    assert agg.add_packet(pkt(1.0, "10.0.0.5", "93.184.216.34",
                              flags=SYN, length=60)) == []
    assert agg.add_packet(pkt(1.5, "10.0.0.5", "93.184.216.34",
                              flags=PSH | ACK, length=500)) == []
    assert agg.add_packet(pkt(2.0, "93.184.216.34", "10.0.0.5",
                              sport=443, dport=40000,
                              flags=ACK, length=100, window=50116)) == []
    closed = agg.add_packet(pkt(2.5, "10.0.0.5", "93.184.216.34",
                                flags=FIN | ACK, length=54))
    assert len(closed) == 1
    cf = closed[0]

    assert agg.open_count == 0
    assert cf.src_ip == "10.0.0.5" and cf.dst_ip == "93.184.216.34"
    assert cf.packets == 4 and cf.bytes == 60 + 500 + 100 + 54

    f = cf.features
    assert f["Total Fwd Packets"] == 3.0
    assert f["Total Backward Packets"] == 1.0
    assert f["Flow Duration"] == pytest.approx(1_500_000.0)  # microseconds
    assert f["Total Length of Fwd Packets"] == 614.0
    assert f["Total Length of Bwd Packets"] == 100.0
    assert f["Down/Up Ratio"] == pytest.approx(100 / 614)
    # IATs in microseconds (CICFlowMeter unit): four packets, three gaps of 0.5s
    assert f["Flow IAT Mean"] == pytest.approx(500_000.0)
    assert f["Flow IAT Min"] == pytest.approx(500_000.0)
    assert f["Flow IAT Max"] == pytest.approx(500_000.0)
    # initial windows come from the first packet of each direction
    assert f["Init_Win_bytes_forward"] == 64240.0
    assert f["Init_Win_bytes_backward"] == 50116.0
    # TCP header = 20 B per packet
    assert f["Fwd Header Length"] == 3 * 20.0
    assert f["Bwd Header Length"] == 20.0
    assert f["SYN Flag Count"] == 1.0 and f["FIN Flag Count"] == 1.0
    assert f["Fwd PSH Flags"] == 1.0


def test_idle_timeout_closes_udp_flow():
    agg = FlowAggregator(idle_timeout_s=10.0, active_timeout_s=3600.0)
    agg.add_packet(pkt(100.0, "10.0.0.5", "8.8.8.8", proto="UDP",
                       dport=53, length=60, flags=0, window=0))
    assert agg.poll(now=105.0) == []          # still inside the idle window
    closed = agg.poll(now=111.0)              # 11 s of silence -> close
    assert len(closed) == 1
    assert closed[0].proto == "UDP"
    assert closed[0].features["Fwd Header Length"] == 8.0   # UDP header


def test_active_timeout_closes_long_flow():
    agg = FlowAggregator(idle_timeout_s=3600.0, active_timeout_s=60.0)
    agg.add_packet(pkt(0.0, "10.0.0.5", "93.184.216.34", flags=SYN))
    agg.add_packet(pkt(5.0, "10.0.0.5", "93.184.216.34",
                       flags=PSH | ACK, length=200))
    assert agg.poll(now=30.0) == []          # active window not reached yet
    closed = agg.poll(now=61.0)
    assert len(closed) == 1
    assert closed[0].features["Flow Duration"] == pytest.approx(5_000_000.0)


def test_non_tcp_udp_and_empty_packets_ignored():
    agg = FlowAggregator()
    assert agg.add_packet(pkt(1.0, "10.0.0.5", "10.0.0.9", proto="ICMP")) == []
    assert agg.add_packet(pkt(1.0, "10.0.0.5", "10.0.0.9", length=0)) == []
    assert agg.open_count == 0


def test_cap_evicts_oldest_open_flow_via_callback():
    seen = []
    agg = FlowAggregator(max_open_flows=1, on_close=seen.append)
    agg.add_packet(pkt(1.0, "10.0.0.5", "93.184.216.34", flags=SYN))
    agg.add_packet(pkt(2.0, "10.0.0.6", "93.184.216.34", flags=SYN,
                       sport=41000))
    assert agg.open_count == 1
    assert len(seen) == 1 and seen[0].src_ip == "10.0.0.5"


def test_flush_closes_everything():
    agg = FlowAggregator()
    agg.add_packet(pkt(1.0, "10.0.0.5", "93.184.216.34", flags=SYN))
    agg.add_packet(pkt(1.1, "10.0.0.6", "93.184.216.34", flags=SYN,
                       sport=41000))
    closed = agg.flush()
    assert len(closed) == 2 and agg.open_count == 0


def test_feature_dict_is_complete_and_finite():
    """Every column the model may expect must exist with a finite value."""
    import math
    agg = FlowAggregator()
    agg.add_packet(pkt(1.0, "10.0.0.5", "93.184.216.34", flags=SYN, length=60))
    agg.add_packet(pkt(1.0, "93.184.216.34", "10.0.0.5", sport=443,
                       dport=40000, flags=ACK, length=40))
    (cf,) = agg.flush()
    assert cf.features, "no features produced"
    for name, value in cf.features.items():
        assert isinstance(value, float), name
        assert math.isfinite(value), f"{name} = {value}"
    # zero-duration flow must not produce inf rates (notebooks replace inf with 0)
    assert cf.features["Flow Duration"] == 0.0
    assert cf.features["Flow Bytes/s"] == 0.0
    assert cf.features["Flow Packets/s"] == 0.0
