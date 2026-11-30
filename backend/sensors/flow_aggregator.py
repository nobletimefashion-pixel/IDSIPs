"""Packets -> closed flows -> CICFlowMeter-style feature dict.

TShark gives one row per packet; the model needs one row per flow.
Key = 5-tuple, both directions merged; the first packet's direction is "forward".
A flow closes on FIN/RST, after idle_timeout_s, or after active_timeout_s.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .tshark_capture import Packet

# TCP flag bits (from the tcp.flags bitmask)
FIN, SYN, RST, PSH, ACK, URG, CWR, ECE = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80


class _Stat:
    """Streaming mean/std (sample std, ddof=1 - pandas default used in the notebooks)."""

    __slots__ = ("n", "mean", "m2", "min", "max")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min: float | None = None
        self.max: float | None = None

    def add(self, v: float) -> None:
        self.n += 1
        d = v - self.mean
        self.mean += d / self.n
        self.m2 += d * (v - self.mean)
        self.min = v if self.min is None else min(self.min, v)
        self.max = v if self.max is None else max(self.max, v)

    @property
    def std(self) -> float:
        return (self.m2 / (self.n - 1)) ** 0.5 if self.n > 1 else 0.0

    @property
    def variance(self) -> float:
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0

    @property
    def total(self) -> float:
        return self.mean * self.n

    @property
    def safe_min(self) -> float:
        return 0.0 if self.min is None else float(self.min)

    @property
    def safe_max(self) -> float:
        return 0.0 if self.max is None else float(self.max)


@dataclass
class ClosedFlow:
    features: dict[str, float]
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    start_ts: float
    end_ts: float
    bytes: int
    packets: int


@dataclass
class _OpenFlow:
    key: tuple
    fwd: tuple[str, str, int, int]       # (src_ip, dst_ip, src_port, dst_port) of first packet
    start_ts: float
    end_ts: float
    fwd_n: int = 0
    bwd_n: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_len: _Stat = field(default_factory=_Stat)
    bwd_len: _Stat = field(default_factory=_Stat)
    all_len: _Stat = field(default_factory=_Stat)
    iat_all: _Stat = field(default_factory=_Stat)
    iat_fwd: _Stat = field(default_factory=_Stat)
    iat_bwd: _Stat = field(default_factory=_Stat)
    last_ts: float = 0.0
    last_fwd_ts: float | None = None
    last_bwd_ts: float | None = None
    init_win_fwd: int | None = None
    init_win_bwd: int | None = None
    flags_fwd: dict[str, int] = field(default_factory=dict)
    flags_bwd: dict[str, int] = field(default_factory=dict)
    flags_all: dict[str, int] = field(default_factory=dict)
    active: _Stat = field(default_factory=_Stat)
    idle: _Stat = field(default_factory=_Stat)
    last_gap_ts: float = 0.0
    proto: str = "TCP"
    prev_ts: float = 0.0


class FlowAggregator:
    def __init__(
        self,
        idle_timeout_s: float = 10.0,
        active_timeout_s: float = 60.0,
        max_open_flows: int = 50000,
        on_close: Callable[[ClosedFlow], None] | None = None,
    ):
        self.idle_timeout_s = idle_timeout_s
        self.active_timeout_s = active_timeout_s
        self.max_open_flows = max_open_flows
        self.on_close = on_close
        self._open: dict[tuple, _OpenFlow] = {}
        self._lock = threading.Lock()
        self.closed_count = 0

    @property
    def open_count(self) -> int:
        return len(self._open)

    # ------------------------------------------------------------------ input
    def add_packet(self, pkt: Packet) -> list[ClosedFlow]:
        closed: list[ClosedFlow] = []
        if pkt.proto not in ("TCP", "UDP") or pkt.length <= 0:
            return closed
        fwd_ep = (pkt.src, pkt.sport)
        # canonical 5-tuple so both directions land in the same flow
        a, b = sorted([(pkt.src, pkt.sport), (pkt.dst, pkt.dport)])
        key = (a[0], a[1], b[0], b[1], pkt.proto)

        with self._lock:
            fl = self._open.get(key)
            if fl is None:
                fl = _OpenFlow(
                    key=key,
                    fwd=(pkt.src, pkt.dst, pkt.sport, pkt.dport),
                    start_ts=pkt.ts,
                    end_ts=pkt.ts,
                    last_ts=pkt.ts,
                    prev_ts=pkt.ts,
                    last_gap_ts=pkt.ts,
                    proto=pkt.proto,
                )
                self._open[key] = fl
                self._enforce_cap()

            is_fwd = (pkt.src, pkt.sport) == (fl.fwd[0], fl.fwd[2])
            self._accrue(fl, pkt, is_fwd)

            # close on FIN/RST (TCP)
            if pkt.proto == "TCP" and (pkt.tcp_flags & (FIN | RST)):
                fl.end_ts = max(fl.end_ts, pkt.ts)
                closed.append(self._close(key))
        return [c for c in closed if c]

    def _accrue(self, fl: _OpenFlow, pkt: Packet, is_fwd: bool) -> None:
        ts = pkt.ts
        gap = max(0.0, ts - fl.prev_ts) if fl.prev_ts else 0.0
        if fl.prev_ts:
            # Active = time carrying packets; idle = silence longer than active_timeout_s
            if gap <= self.active_timeout_s:
                fl.active.add(gap)
            else:
                fl.idle.add(gap)
        fl.prev_ts = ts

        if fl.last_ts and ts != fl.last_ts:
            fl.iat_all.add((ts - fl.last_ts) * 1e6)   # microseconds (CICFlowMeter unit)
        fl.last_ts = max(fl.last_ts, ts)
        fl.end_ts = max(fl.end_ts, ts)

        length = float(pkt.length)
        fl.all_len.add(length)
        if is_fwd:
            if fl.fwd_n and fl.last_fwd_ts is not None:
                fl.iat_fwd.add((ts - fl.last_fwd_ts) * 1e6)
            fl.last_fwd_ts = ts
            fl.fwd_n += 1
            fl.fwd_bytes += pkt.length
            fl.fwd_len.add(length)
            if fl.init_win_fwd is None:
                fl.init_win_fwd = pkt.window
            for name, bit in (("SYN", SYN), ("FIN", FIN), ("RST", RST),
                              ("PSH", PSH), ("ACK", ACK), ("URG", URG),
                              ("CWR", CWR), ("ECE", ECE)):
                if pkt.tcp_flags & bit:
                    fl.flags_fwd[name] = fl.flags_fwd.get(name, 0) + 1
        else:
            if fl.bwd_n and fl.last_bwd_ts is not None:
                fl.iat_bwd.add((ts - fl.last_bwd_ts) * 1e6)
            fl.last_bwd_ts = ts
            fl.bwd_n += 1
            fl.bwd_bytes += pkt.length
            fl.bwd_len.add(length)
            if fl.init_win_bwd is None:
                fl.init_win_bwd = pkt.window
            for name, bit in (("SYN", SYN), ("FIN", FIN), ("RST", RST),
                              ("PSH", PSH), ("ACK", ACK), ("URG", URG),
                              ("CWR", CWR), ("ECE", ECE)):
                if pkt.tcp_flags & bit:
                    fl.flags_bwd[name] = fl.flags_bwd.get(name, 0) + 1
        if pkt.proto == "TCP":
            for name, bit in (("FIN", FIN), ("SYN", SYN), ("RST", RST),
                              ("PSH", PSH), ("ACK", ACK), ("URG", URG),
                              ("CWR", CWR), ("ECE", ECE)):
                if pkt.tcp_flags & bit:
                    fl.flags_all[name] = fl.flags_all.get(name, 0) + 1

    # -------------------------------------------------------------- timeouts
    def poll(self, now: float | None = None) -> list[ClosedFlow]:
        """Close flows that hit the idle or active timeout."""
        now = now if now is not None else time.time()
        closed: list[ClosedFlow] = []
        with self._lock:
            for key in list(self._open):
                fl = self._open[key]
                if now - fl.last_ts >= self.idle_timeout_s:
                    closed.append(self._close(key))
                elif now - fl.start_ts >= self.active_timeout_s:
                    closed.append(self._close(key))
        return [c for c in closed if c]

    def flush(self) -> list[ClosedFlow]:
        """Close everything (end of pcap / shutdown)."""
        with self._lock:
            closed = [self._close(k) for k in list(self._open)]
        return [c for c in closed if c]

    def _enforce_cap(self) -> None:
        while len(self._open) > self.max_open_flows:
            oldest = min(self._open, key=lambda k: self._open[k].start_ts)
            self._close(oldest)

    def _close(self, key: tuple) -> ClosedFlow | None:
        fl = self._open.pop(key, None)
        if fl is None:
            return None
        self.closed_count += 1
        cf = self._build(fl)
        if self.on_close and cf:
            try:
                self.on_close(cf)
            except Exception:
                pass
        return cf

    # -------------------------------------------------------------- features
    def _build(self, fl: _OpenFlow) -> ClosedFlow | None:
        total_pkts = fl.fwd_n + fl.bwd_n
        if total_pkts == 0:
            return None
        duration_us = max(0.0, (fl.end_ts - fl.start_ts) * 1e6)
        duration_s = duration_us / 1e6
        total_bytes = fl.fwd_bytes + fl.bwd_bytes

        def per_sec(v: float) -> float:
            # training notebooks replaced inf (0-duration flows) with 0
            return v / duration_s if duration_s > 0 else 0.0

        def mean_std(st: _Stat) -> tuple[float, float]:
            return (st.mean if st.n else 0.0), (st.std if st.n else 0.0)

        f_len_mean, f_len_std = mean_std(fl.fwd_len)
        b_len_mean, b_len_std = mean_std(fl.bwd_len)
        all_mean, all_std = mean_std(fl.all_len)
        fwd_hdr = (20.0 if fl.proto == "TCP" else 8.0) * fl.fwd_n
        bwd_hdr = (20.0 if fl.proto == "TCP" else 8.0) * fl.bwd_n

        feats: dict[str, float] = {
            # ---- basic flow stats
            "Destination Port": float(fl.fwd[3]),               # destination port (needed by Isolation Forest model)
            "Flow Duration": duration_us,                       # (last - first packet) in microseconds
            "Total Fwd Packets": float(fl.fwd_n),               # packets first-seen direction
            "Total Backward Packets": float(fl.bwd_n),          # packets the other direction
            "Total Length of Fwd Packets": float(fl.fwd_bytes), # sum of fwd frame lengths
            "Total Length of Bwd Packets": float(fl.bwd_bytes), # sum of bwd frame lengths
            # ---- packet length stats (frame.len, all directions)
            "Fwd Packet Length Max": fl.fwd_len.safe_max,
            "Fwd Packet Length Min": fl.fwd_len.safe_min,
            "Fwd Packet Length Mean": f_len_mean,
            "Fwd Packet Length Std": f_len_std,
            "Bwd Packet Length Max": fl.bwd_len.safe_max,
            "Bwd Packet Length Min": fl.bwd_len.safe_min,
            "Bwd Packet Length Mean": b_len_mean,
            "Bwd Packet Length Std": b_len_std,
            "Min Packet Length": fl.all_len.safe_min,
            "Max Packet Length": fl.all_len.safe_max,
            "Packet Length Mean": all_mean,
            "Packet Length Std": all_std,
            "Packet Length Variance": fl.all_len.variance,
            # ---- rates
            "Flow Bytes/s": per_sec(total_bytes),               # total bytes / duration seconds
            "Flow Packets/s": per_sec(total_pkts),
            "Fwd Packets/s": per_sec(fl.fwd_n),
            "Bwd Packets/s": per_sec(fl.bwd_n),
            # ---- inter-arrival times (microseconds)
            "Flow IAT Mean": fl.iat_all.mean if fl.iat_all.n else 0.0,
            "Flow IAT Std": fl.iat_all.std,
            "Flow IAT Max": fl.iat_all.safe_max,
            "Flow IAT Min": fl.iat_all.safe_min,
            "Fwd IAT Total": fl.iat_fwd.total if fl.iat_fwd.n else 0.0,
            "Fwd IAT Mean": fl.iat_fwd.mean if fl.iat_fwd.n else 0.0,
            "Fwd IAT Std": fl.iat_fwd.std,
            "Fwd IAT Max": fl.iat_fwd.safe_max,
            "Fwd IAT Min": fl.iat_fwd.safe_min,
            "Bwd IAT Total": fl.iat_bwd.total if fl.iat_bwd.n else 0.0,
            "Bwd IAT Mean": fl.iat_bwd.mean if fl.iat_bwd.n else 0.0,
            "Bwd IAT Std": fl.iat_bwd.std,
            "Bwd IAT Max": fl.iat_bwd.safe_max,
            "Bwd IAT Min": fl.iat_bwd.safe_min,
            # ---- TCP flags: "Fwd *"/"Bwd *" = per-direction; plain = whole flow
            # NOTE: CICIDS2017 / model_meta uses "CWE Flag Count" (dataset typo for CWR)
            "Fwd PSH Flags": float(fl.flags_fwd.get("PSH", 0)),
            "Bwd PSH Flags": float(fl.flags_bwd.get("PSH", 0)),
            "Fwd URG Flags": float(fl.flags_fwd.get("URG", 0)),
            "Bwd URG Flags": float(fl.flags_bwd.get("URG", 0)),
            "FIN Flag Count": float(fl.flags_all.get("FIN", 0)),
            "SYN Flag Count": float(fl.flags_all.get("SYN", 0)),
            "RST Flag Count": float(fl.flags_all.get("RST", 0)),
            "PSH Flag Count": float(fl.flags_all.get("PSH", 0)),
            "ACK Flag Count": float(fl.flags_all.get("ACK", 0)),
            "URG Flag Count": float(fl.flags_all.get("URG", 0)),
            "CWE Flag Count": float(fl.flags_all.get("CWR", 0)),
            "ECE Flag Count": float(fl.flags_all.get("ECE", 0)),
            # ---- headers / windows
            "Fwd Header Length": fwd_hdr,                       # ~20B TCP (no options captured) per fwd pkt
            "Bwd Header Length": bwd_hdr,
            # CICFlowMeter CSV exports a duplicate fwd header column as Fwd Header Length.1
            "Fwd Header Length.1": fwd_hdr,
            "Init_Win_bytes_forward": float(fl.init_win_fwd or 0),  # TCP window of first fwd packet
            "Init_Win_bytes_backward": float(fl.init_win_bwd or 0), # TCP window of first bwd packet
            "min_seg_size_forward": (20.0 if fl.proto == "TCP" else 8.0),  # smallest fwd header
            # ---- segment / size averages
            "Average Packet Size": total_bytes / total_pkts if total_pkts else 0.0,
            "Avg Fwd Segment Size": f_len_mean,
            "Avg Bwd Segment Size": b_len_mean,
            # ---- direction ratio: backward bytes / forward bytes
            "Down/Up Ratio": (fl.bwd_bytes / fl.fwd_bytes) if fl.fwd_bytes else 0.0,
            # ---- subflows: FlowMeter splits at segment boundaries; totals for a
            # single-segment flow are identical, verified against CICFlowMeter later
            "Subflow Fwd Packets": float(fl.fwd_n),
            "Subflow Fwd Bytes": float(fl.fwd_bytes),
            "Subflow Bwd Packets": float(fl.bwd_n),
            "Subflow Bwd Bytes": float(fl.bwd_bytes),
            # ---- active/idle periods (gaps <= active_timeout vs silence)
            "Active Mean": fl.active.mean if fl.active.n else 0.0,
            "Active Std": fl.active.std,
            "Active Max": fl.active.safe_max,
            "Active Min": fl.active.safe_min,
            "Idle Mean": fl.idle.mean if fl.idle.n else 0.0,
            "Idle Std": fl.idle.std,
            "Idle Max": fl.idle.safe_max,
            "Idle Min": fl.idle.safe_min,
            # ---- bulk features: CICFlowMeter bulk detection rarely fires; 0 in CICIDS2017
            "Fwd Avg Bytes/Bulk": 0.0,
            "Fwd Avg Packets/Bulk": 0.0,
            "Fwd Avg Bulk Rate": 0.0,
            "Bwd Avg Bytes/Bulk": 0.0,
            "Bwd Avg Packets/Bulk": 0.0,
            "Bwd Avg Bulk Rate": 0.0,
            # ---- forward packets carrying payload (approx: fwd pkts minus SYN/FIN-only)
            "act_data_pkt_fwd": float(max(0, fl.fwd_n - fl.flags_fwd.get("SYN", 0))),
        }
        return ClosedFlow(
            features=feats,
            src_ip=fl.fwd[0],
            dst_ip=fl.fwd[1],
            src_port=fl.fwd[2],
            dst_port=fl.fwd[3],
            proto=fl.proto,
            start_ts=fl.start_ts,
            end_ts=fl.end_ts,
            bytes=total_bytes,
            packets=total_pkts,
        )
