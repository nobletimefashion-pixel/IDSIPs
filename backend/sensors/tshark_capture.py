"""Spawn tshark, parse per-packet fields from stdout (live or offline pcap)."""
from __future__ import annotations

import logging
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .. import discovery

log = logging.getLogger("sentinelnet.tshark")

PROTO_NAMES = {6: "TCP", 17: "UDP"}

# Fields requested from tshark, in this exact order (separator = ',').
# Indices 0-12 feed the flow features (do NOT reorder - tests and the
# model depend on them); 13+ are telemetry-only (MAC / network contacts)
# and never touch flow aggregation.
FIELDS = [
    "frame.time_epoch",   # 0
    "ip.src",             # 1
    "ip.dst",             # 2
    "ipv6.src",           # 3
    "ipv6.dst",           # 4
    "ip.proto",           # 5
    "tcp.srcport",        # 6
    "tcp.dstport",        # 7
    "udp.srcport",        # 8
    "udp.dstport",        # 9
    "frame.len",          # 10
    "tcp.flags",          # 11
    "tcp.window_size_value",  # 12
    "eth.src",            # 13  source MAC (Ethernet)
    "wlan.sa",            # 14  source MAC (802.11)
    "dns.qname",          # 15  DNS query name  -> network contacts
    "tls.handshake.extensions_server_name",  # 16  TLS SNI
    "http.host",          # 17  HTTP Host header -> network contacts
]


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    proto: str          # "TCP" | "UDP" | other number as string
    sport: int
    dport: int
    length: int
    tcp_flags: int      # raw bitmask, 0 for UDP
    window: int         # TCP window size (0 for UDP)
    mac: str = ""       # source MAC address (eth.src / wlan.sa)
    domain: str = ""    # best-effort network-contact domain for this packet
    domain_src: str = ""  # where the domain came from: dns | sni | http


def build_args(
    tshark_path: str,
    interface: str | None,
    capture_filter: str,
    pcap_file: str | None = None,
) -> list[str]:
    """Argument list only - never shell=True.

    The DNS field name is adapted to the tshark binary in use: Wireshark 4.2+
    renamed ``dns.qname`` to ``dns.qry.name`` and tshark exits 1 (capturing
    nothing) when ANY requested field is unknown, so one renamed field would
    silently break the whole capture. Positions never change, so the parser's
    column indices stay valid (see FIELDS / parse_line).
    """
    args = [tshark_path]
    if pcap_file:
        args += ["-r", str(pcap_file)]
    else:
        args += ["-i", interface or "any"]
    # -n: no name resolution, -l: line-buffered stdout
    args += [
        "-l", "-n",
        "-T", "fields",
        "-E", "separator=,",
        "-E", "occurrence=f",
    ]
    # A capture filter (-f) is only valid on a live interface. tshark rejects
    # it together with -r ("Only read filters, not capture filters, can be
    # specified when reading a capture file") and exits 1, which would
    # silently replay ZERO packets in --pcap mode.
    if not pcap_file:
        args += ["-f", capture_filter]
    fields = list(FIELDS)
    known = discovery.tshark_field_support(tshark_path)
    if known is not None and "dns.qname" not in known and "dns.qry.name" in known:
        fields[15] = "dns.qry.name"
    for f in fields:
        args += ["-e", f]
    return args


def parse_line(line: str) -> Packet | None:
    """Defensive parser: empty/short/IPv6/malformed lines must never crash the loop."""
    line = line.strip()
    if not line or line.startswith("tshark:"):
        return None
    parts = line.split(",")
    if len(parts) < 11:
        return None
    try:
        ts = float(parts[0])
    except ValueError:
        return None

    src = parts[1].strip() or parts[3].strip()
    dst = parts[2].strip() or parts[4].strip()
    if not src or not dst:
        return None

    proto_raw = parts[5].strip()
    try:
        proto_num = int(proto_raw)
    except ValueError:
        return None
    proto = PROTO_NAMES.get(proto_num, proto_raw)

    def port(a: str, b: str) -> int:
        for v in (a, b):
            v = v.strip()
            if v:
                try:
                    return int(v)
                except ValueError:
                    break
        return 0

    sport = port(parts[6], parts[8])
    dport = port(parts[7], parts[9])

    try:
        length = int(parts[10])
    except ValueError:
        length = 0

    flags = 0
    if len(parts) > 11 and parts[11].strip():
        try:
            flags = int(parts[11].strip(), 16)
        except ValueError:
            flags = 0

    window = 0
    if len(parts) > 12 and parts[12].strip():
        try:
            window = int(parts[12].strip())
        except ValueError:
            window = 0

    if proto not in ("TCP", "UDP"):
        sport = dport = 0

    # ---- telemetry-only fields (13+): MAC + network-contact sources -------
    mac = ""
    for i in (13, 14):  # eth.src, wlan.sa
        if len(parts) > i and parts[i].strip():
            mac = parts[i].strip()
            break

    domain = ""
    domain_src = ""
    if len(parts) > 15 and parts[15].strip():
        domain, domain_src = parts[15].strip().lower().rstrip("."), "dns"
    if not domain and len(parts) > 16 and parts[16].strip():
        domain, domain_src = parts[16].strip().lower(), "sni"
    if not domain and len(parts) > 17 and parts[17].strip():
        raw = parts[17].strip().lower()
        # http.host may be "host" or "host:port"
        domain = raw.split(":", 1)[0]
        domain_src = "http"

    return Packet(ts, src, dst, proto, sport, dport, length, flags, window,
                  mac=mac, domain=domain, domain_src=domain_src)



def _resolve_tshark_path(path: str) -> str:
    """Resolve a configured tshark path across OSes (see discovery.find_tool)."""
    found = discovery.find_tshark(path)
    return str(found) if found else path


class TsharkCapture:
    """Runs tshark as a child process and calls `on_packet` for every parsed row.

    Live mode restarts with exponential backoff if tshark exits.
    Offline mode (`pcap_file`) runs once through the same parser.
    """

    def __init__(
        self,
        tshark_path: str,
        interface: str,
        capture_filter: str,
        on_packet: Callable[[Packet], None],
        pcap_file: str | None = None,
    ):
        self.tshark_path = _resolve_tshark_path(tshark_path)
        self.interface = interface
        self.capture_filter = capture_filter
        self.on_packet = on_packet
        self.pcap_file = pcap_file
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc: subprocess.Popen | None = None
        self.last_packet_ts: float | None = None
        self.last_error: str | None = None
        self.running = False
        self.finished = False
        self.packets = 0

    # ---------------------------------------------------------------- control
    def start(self) -> None:
        self._thread = threading.Thread(target=self.run, name="tshark", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:  # pragma: no cover
                proc.kill()

    # ------------------------------------------------------------------- run
    def run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            args = build_args(self.tshark_path, self.interface, self.capture_filter, self.pcap_file)
            try:
                self._proc = subprocess.Popen(
                    args,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,      # line buffered
                )
            except FileNotFoundError:
                self.last_error = f"tshark not found: {self.tshark_path}"
                log.error(self.last_error)
                return
            except OSError as e:
                self.last_error = f"cannot start tshark: {e}"
                log.error(self.last_error)
                return

            self.running = True
            self.last_error = None
            log.info("tshark started: %s", " ".join(args))
            try:
                assert self._proc.stdout is not None
                for line in self._proc.stdout:
                    if self._stop.is_set():
                        break
                    pkt = parse_line(line)
                    if pkt is None:
                        continue
                    self.packets += 1
                    self.last_packet_ts = pkt.ts
                    try:
                        self.on_packet(pkt)
                    except Exception:
                        log.exception("packet handler failed")
                self._proc.wait(timeout=5)
            except Exception as e:
                self.last_error = f"tshark read error: {e}"
                log.exception("tshark read error")
            finally:
                self.running = False
                rc = self._proc.poll()
                stderr = ""
                try:
                    if self._proc.stderr:
                        stderr = self._proc.stderr.read() or ""
                except Exception:
                    pass
                self._proc = None

            if self._stop.is_set():
                break
            if self.pcap_file:
                # offline replay is a one-shot run
                self.finished = True
                if rc not in (0, None):
                    self.last_error = f"tshark exited {rc}: {stderr.strip()[:300]}"
                return
            # A dumpcap permission failure is permanent for this session
            # (tshark exits 0 after "Couldn't run dumpcap"): retrying cannot
            # fix it and just spins the process. Surface the exact fix once,
            # report "down", and stop.
            if discovery._permission_denied(stderr):
                fix = discovery.capture_permission_fix()
                self.last_error = f"cannot capture - {fix}"
                log.error("tshark %s", self.last_error)
                return
            if rc not in (0, None):
                self.last_error = f"tshark exited {rc}: {stderr.strip()[:300]}"
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)

    # ---------------------------------------------------------------- health
    def status(self, mode: str) -> tuple[str, str]:
        if mode == "demo":
            return "ok", "demo mode: capture not used"
        if self.last_error and not self.running:
            return "down", self.last_error
        if self.pcap_file:
            if self.finished:
                return "ok", f"pcap replay finished ({self.packets} packets)"
            return "ok", "replaying pcap" if self.running else "starting"
        if self.running:
            return "ok", f"capturing on {self.interface} ({self.packets} packets)"
        if self.last_error:
            return "down", self.last_error
        return "degraded", "tshark not running yet"


def capture_from_pcap(pcap: str | Path, on_packet: Callable[[Packet], None],
                      tshark_path: str = "tshark") -> TsharkCapture:
    """Offline mode used by `--pcap` and the tests."""
    cap = TsharkCapture(tshark_path, "", "not used", on_packet, pcap_file=str(pcap))
    return cap
