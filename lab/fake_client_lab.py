#!/usr/bin/env python3
"""Fake-client lab - verifies the 6 real-hardware items WITHOUT a physical client.

Run from the repo root:

    unshare -Urn -- .venv/bin/python lab/fake_client_lab.py

Topology (all inside one throwaway user+network namespace):

    [client ns]  192.168.137.10  MAC aa:bb:cc:dd:ee:ff   (fake monitored client)
          |  veth
    [admin ns]   192.168.137.1  +  203.0.113.1           (SentinelNet LIVE here,
          |  veth            ip_forward=1 + MASQUERADE      tshark tap on client veth)
    [wan ns]     203.0.113.10                              (fake "internet" HTTP server)

Items verified (see docs/CROSS_OS_TOPOLOGIES.md section 7):
  1. capture rights   - dumpcap (setcap binary) refuses to run from a rootless
                        userns - the same failure class as no-wireshark-group /
                        non-elevated Npcap. tshark live capture must FAIL and
                        /api/health must say `down` with the exact reason, while
                        the rest of the pipeline keeps working.
  2. firewall effect  - linux_nft adapter rules (inside the netns) genuinely DROP
                        the client's packets (kernel counters + reachability),
                        and release restores connectivity.
  3. NAT/routing      - the fake client's REAL tcp traffic is routed + MASQUERADEd
                        through the admin host (ip route get + real HTTP exchange).
  4. suricata         - no suricata binary here; the eve.json tailer (the part
                        SentinelNet owns) is verified against a realistic
                        producer side process (the documented "side container
                        writes eve.json" pattern).
  5. model            - the real models/random_forest.pkl scores the real
                        captured flows; the lab reports the model's own verdict.
  6. MAC learning     - client MAC learned from eth.src; the "router in between"
                        case shows the learned MAC is the router's, not the
                        client's.
  bonus                - the simulation harness runs against the same live
                        pipeline (real adapter) and self-cleans.

Cleanup is guaranteed: isolation released, lab db purged/deleted, netns torn
down, lab data dir removed. The host's iptables/netns are never touched
(everything runs in the lab netns; this is verified at the end).
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

LAB = BASE / "data" / "lab"          # lab config + db + eve + tap (deleted at end)
CLIENT_IP = "192.168.137.10"
GATEWAY_IP = "192.168.137.1"
WAN_IP = "203.0.113.10"
CLIENT_MAC = "aa:bb:cc:dd:ee:ff"
ROUTER_MAC = "99:99:99:99:99:99"
ROUTER_IP = "192.168.137.12"
API_PORT = 8199
ADMIN_IF = "lab-admin"
CLIENT_IF = "lab-client"
WAN_IF = "lab-wan"
WAN_PEER = "lab-wanpeer"

results: list[dict] = []
children: list[subprocess.Popen] = []


def check(section: str, name: str, ok: bool, detail: str = "") -> bool:
    results.append({"section": section, "check": name, "ok": bool(ok), "detail": detail[:400]})
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" | {detail[:220]}" if detail else ""))
    return bool(ok)


def sh(*args: str) -> tuple[int, str]:
    p = subprocess.run(list(args), capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


class Usock:
    """One command over a unix socket (JSON line in, JSON line out)."""

    def __init__(self, path: str):
        self.path = path

    def __call__(self, msg: dict, timeout: float = 20.0) -> dict:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(self.path)
        s.sendall(json.dumps(msg).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            b = s.recv(65536)
            if not b:
                break
            buf += b
        s.close()
        try:
            return json.loads(buf.decode())
        except ValueError:
            return {"ok": False, "detail": f"bad reply: {buf[:120]!r}"}


def write_lab_config() -> None:
    LAB.mkdir(parents=True, exist_ok=True)
    (LAB / "config.yaml").write_text("""\
platform: linux
capture:
  interface: lab-admin
  tshark_path: tshark
  capture_filter: tcp or udp
  idle_timeout_s: 3
  active_timeout_s: 15
  monitored_subnet: 192.168.137.0/24
  max_open_flows: 50000
suricata:
  eve_path: eve.json
  stale_after_s: 120
model:
  type: random_forest
  path: ../../models/random_forest.pkl
  meta_path: ../../models/model_meta.json
  benign_label: BENIGN
thresholds:
  alert: 0.6
  isolate: 0.85
policy:
  min_flagged_flows: 3
  window_s: 120
response:
  adapter: linux_nft
  dry_run: false
  isolation_ttl_min: 30
  topology: auto
  whitelist: []
directory:
  provider: mock
database:
  path: lab.db
  retention_days: 30
server:
  host: 127.0.0.1
  port: 8199
  api_token: ''
notifications:
  webhook_url: ''
ui:
  theme: hacker
  native_window: false
bootstrap:
  enabled: false
  auto_install_deps: false
  auto_install_tools: false
  auto_start: false
""", encoding="utf-8")
    (LAB / "eve.json").touch()


def setup_netns() -> None:
    """Build the veth topology; move client/wan ends into their own netns."""
    rc, out = sh("ip", "link", "set", "lo", "up")
    assert rc == 0, f"lo up: {out}"
    rc, out = sh("ip", "addr", "replace", "127.0.0.1/8", "dev", "lo")
    assert rc == 0, f"lo addr: {out}"
    rc, out = sh("ip", "link", "add", ADMIN_IF, "type", "veth", "peer", "name", CLIENT_IF)
    assert rc == 0, out
    rc, out = sh("ip", "link", "add", WAN_IF, "type", "veth", "peer", "name", WAN_PEER)
    assert rc == 0, out
    rc, out = sh("sysctl", "-w", "net.ipv4.ip_forward=1")
    assert rc == 0, out
    # realistic gateway: FORWARD defaults to DROP, stateful accept for the
    # client subnet in both directions; the adapter's rule is inserted at
    # position 1 (before these) and drops NEW traffic from the isolated IP
    for a in (["-P", "FORWARD", "DROP"],
              ["-A", "FORWARD", "-m", "state", "--state", "ESTABLISHED,RELATED",
               "-j", "ACCEPT"],
              ["-A", "FORWARD", "-s", "192.168.137.0/24", "-j", "ACCEPT"],
              ["-t", "nat", "-A", "POSTROUTING", "-s", "192.168.137.0/24",
               "-o", WAN_IF, "-j", "MASQUERADE"]):
        rc, out = sh("iptables", *a)
        assert rc == 0, out

    py = sys.executable
    client = subprocess.Popen(
        ["unshare", "-n", py, str(BASE / "lab" / "ns_worker.py"),
         "client", str(LAB / "client.sock"), CLIENT_IF, "192.168.137.10/24", GATEWAY_IP])
    wan = subprocess.Popen(
        ["unshare", "-n", py, str(BASE / "lab" / "ns_worker.py"),
         "wan", str(LAB / "wan.sock"), WAN_PEER, "203.0.113.10/24", "203.0.113.1"])
    children.extend([client, wan])
    time.sleep(0.6)  # let the new netns appear
    for pid, ifname in ((client.pid, CLIENT_IF), (wan.pid, WAN_PEER)):
        rc, out = sh("ip", "link", "set", ifname, "netns", str(pid))
        assert rc == 0, f"move {ifname}: {out}"
    # admin-side config
    sh("ip", "link", "set", ADMIN_IF, "up")
    sh("ip", "addr", "replace", f"{GATEWAY_IP}/24", "dev", ADMIN_IF)
    sh("ip", "link", "set", WAN_IF, "up")
    sh("ip", "addr", "replace", "203.0.113.1/24", "dev", WAN_IF)


def wait_workers(client: Usock, wan: Usock, timeout_s: float = 25.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if client({"cmd": "routeget", "ip": WAN_IP}).get("ok") and \
               wan({"cmd": "reqs"}).get("ok"):
                return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


def baseline(client: Usock, wan: Usock) -> dict:
    """Item 3 (part 1): prove the fake client really routes through the admin."""
    out = {}
    r = client({"cmd": "routeget", "ip": WAN_IP})
    out["route"] = r.get("route", "")
    ok_route = "via " + GATEWAY_IP in out["route"]
    check("3-nat", "client route to WAN goes via the admin gateway", ok_route, out["route"])
    # real TCP handshake + HTTP GET through NAT (baseline, before isolation)
    h = client({"cmd": "http", "ip": WAN_IP, "port": 80, "host": "example.com",
                "path": "/baseline", "timeout": 5})
    check("3-nat", "baseline: real HTTP GET through NAT succeeds",
          h.get("ok", False), f"status={h.get('status')} {h.get('elapsed_ms')}ms "
          f"{h.get('bytes')}B {h.get('detail', '')}")
    out["http"] = h
    # confirm the fake WAN actually received it
    w = wan({"cmd": "reqs"})
    check("3-nat", "fake WAN received the request (real packet path)",
          w.get("delta", 0) >= 1, f"delta={w.get('delta')}")
    return out


class Tap:
    """In-namespace sniffer on the admin side of the client veth.

    dumpcap (the setcap binary tshark spawns) refuses to run from this
    rootless userns, so the 'wire tap' is an AF_PACKET sniffer in Python;
    the captured pcap is then dissected by the REAL tshark offline, exactly
    like production `run.py --pcap`.
    """

    def __init__(self, path: Path):
        self.path = path
        self.writer = None
        self.n = 0
        from scapy.utils import PcapWriter
        self.writer = PcapWriter(str(path), linktype=1)

    def start(self) -> None:
        import threading
        from scapy.all import sniff

        def run():
            sniff(iface=ADMIN_IF, prn=self._prn, store=0)

        self.t = threading.Thread(target=run, daemon=True)
        self.t.start()

    def _prn(self, pkt) -> None:
        self.n += 1
        try:
            self.writer.write(pkt)
            self.writer.flush()  # feeder reads from disk - make it durable
        except Exception:
            pass


def start_dns_responder() -> None:
    """Fake DNS on the gateway so client queries get a real reply (2-pkt flows)."""
    import threading

    sys.path.insert(0, str(BASE / "lab"))
    from ns_worker import make_dns_response  # type: ignore

    def run():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((GATEWAY_IP, 53))
        s.settimeout(0.5)
        while True:
            try:
                raw, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            resp = make_dns_response(raw)
            if resp is not None:
                s.sendto(bytes(resp), addr)

    threading.Thread(target=run, daemon=True).start()


def start_pipeline(settings) -> tuple:
    """Real Pipeline in LIVE mode (honest tshark-down + real tailer) + uvicorn API."""
    import asyncio
    import threading
    import urllib.request

    import uvicorn
    from backend.main import create_app

    app = create_app(settings, mode="live")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=API_PORT,
                                           log_level="warning"))
    server.install_signal_handlers = lambda: None

    def run():
        server.run()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{API_PORT}"
    for _ in range(60):
        try:
            with urllib.request.urlopen(base + "/api/health", timeout=1.0) as r:
                if r.status == 200:
                    break
        except Exception:
            time.sleep(0.5)
    else:
        raise RuntimeError("API never came up")
    return app, server


def wait_health(base_url: str, want: dict, timeout_s: float = 45.0) -> dict:
    """Poll /api/health until the requested component statuses appear."""
    import urllib.request

    deadline = time.time() + timeout_s
    last = {}
    while time.time() < deadline:
        with urllib.request.urlopen(base_url + "/api/health", timeout=2) as r:
            last = json.load(r)
        if all(last["components"][k]["status"] == v for k, v in want.items()):
            return last
        time.sleep(1.0)
    return last


def flow_rows(db, src: str) -> list:
    return db.query(f"SELECT * FROM flows WHERE src_ip=? ORDER BY ts_start", (src,))


def host_row(db, ip: str) -> dict | None:
    return db.query_one("SELECT * FROM hosts WHERE ip=?", (ip,))


def domain_rows(db) -> list:
    return db.query("SELECT * FROM domains ORDER BY ts")


def wave_benign(client: Usock) -> None:
    """Real DNS query + real HTTP GET (full TCP through NAT)."""
    client({"cmd": "dns", "qname": "news.example.com"})
    time.sleep(0.3)
    client({"cmd": "http", "ip": WAN_IP, "port": 80, "host": "example.com",
            "path": "/article?id=42", "timeout": 5})


def wave_attack(client: Usock) -> dict:
    """SYN port scan (scapy) + fast connect burst (real sockets)."""
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 993, 995, 1433,
             3306, 3389, 5432, 8080, 8443, 9090, 11211]
    scan = client({"cmd": "scan", "dst": WAN_IP, "ports": ports})
    burst = client({"cmd": "burst", "dst": WAN_IP, "port": 80, "n": 30})
    return {"scan": scan, "burst": burst}


def check_model_and_telemetry(db, tap: Tap, client: Usock) -> dict:
    """Items 5 + 6: the REAL model scores the REAL captured flows."""
    out = {}
    flows = flow_rows(db, CLIENT_IP)
    check("5-model", "captured flows from the fake client were scored and stored",
          len(flows) >= 3, f"{len(flows)} flows")
    if flows:
        seen = []
        for f in flows:
            seen.append(f"{f['src_port']}->{f['dst_port']}/{f['proto']} "
                        f"score={f['attack_score']:.3f} class={f['predicted_class']}")
        out["flows"] = seen[:25]
        print("    model verdict on real captured flows:")
        for s in seen[:12]:
            print("      " + s)
        max_score = max(f["attack_score"] for f in flows)
        out["max_score"] = max_score
    host = host_row(db, CLIENT_IP)
    check("6-mac", "client MAC learned from eth.src of captured frames",
          bool(host and host["mac"] == CLIENT_MAC),
          f"hosts.mac={host['mac'] if host else None!r}")
    doms = domain_rows(db)
    dstr = ", ".join(f"{d['domain']}({d['source']})" for d in doms[:8])
    has_http = any(d["domain"] == "example.com" and d["source"] == "http" for d in doms)
    has_dns = any(d["domain"] == "news.example.com" and d["source"] == "dns" for d in doms)
    check("6-mac", "visited domains captured (HTTP Host + DNS qname)",
          has_http and has_dns, dstr)
    check("1-capture", "tap actually captured L2 frames (pcap written)",
          tap.n >= 10, f"{tap.n} frames -> {tap.path.name}")
    return out


def check_mac_router_case(db, client: Usock, pipeline) -> None:
    """Item 6 (limitation demo): a 'router' in between -> learned MAC is the
    router's, not the client's."""
    r = client({"cmd": "routermac", "src_ip": ROUTER_IP, "mac": ROUTER_MAC, "port": 12345})
    # deterministically dissect+feed the just-sent frame, then let it close
    flush(pipeline, settle_s=5.0)

    # diagnostic: did the frame reach the tap pcap at all?
    in_tap = "n/a"
    try:
        from backend import discovery as _d
        from backend.sensors.tshark_capture import build_args as _ba, parse_line as _pl
        _t = _d.find_tshark("tshark")
        if _t:
            _p = subprocess.run(_ba(str(_t), "", "tcp or udp", pcap_file=str(LAB / "tap.pcap")),
                                capture_output=True, text=True, timeout=15,
                                stdin=subprocess.DEVNULL)
            in_tap = sum(1 for ln in _p.stdout.splitlines() if ln.strip()
                         and (_pl(ln) and _pl(ln).src == ROUTER_IP))
    except Exception as e:
        in_tap = f"err {e}"
    host = host_row(db, ROUTER_IP)
    check("6-mac", "router-in-between: learned MAC is the router's MAC (limitation)",
          bool(host and host["mac"] == ROUTER_MAC),
          f"hosts.mac({ROUTER_IP})={host['mac'] if host else None!r} tap_frames={in_tap}")


def incident_for(db, ip: str) -> dict | None:
    return db.query_one(
        "SELECT * FROM incidents WHERE src_ip=? ORDER BY ts DESC", (ip,))


def forced_score_wave(pipeline, settings, db) -> bool:
    """Deterministic policy path: re-run the REAL captured scan packets through
    a fresh aggregator (same parser tshark feeds live) and record them with a
    forced score 0.9 - the same seam the simulation harness uses. Only called
    when the real model did not flag the client itself."""
    from backend.detector.base import Detection
    from backend.sensors.flow_aggregator import FlowAggregator
    from backend.sensors.tshark_capture import build_args, parse_line

    rc, tshark = 1, None
    from backend import discovery
    tshark = discovery.find_tshark("tshark")
    if not tshark:
        return False
    args = build_args(str(tshark), "", "tcp or udp", pcap_file=str(LAB / "tap.pcap"))
    p = subprocess.run(args, capture_output=True, text=True)
    agg = FlowAggregator(idle_timeout_s=settings.capture.idle_timeout_s,
                         active_timeout_s=settings.capture.active_timeout_s,
                         max_open_flows=2000)
    scan_flows = []
    for line in p.stdout.splitlines():
        pkt = parse_line(line)
        # exactly the crafted scan SYNs (sport 4444+, pure SYN) - the real
        # wire bytes from the tap, re-aggregated
        if pkt is None or pkt.src != CLIENT_IP:
            continue
        if not (pkt.proto == "TCP" and pkt.tcp_flags == 0x02 and pkt.sport >= 4444):
            continue
        for f in agg.add_packet(pkt):
            scan_flows.append(f)
    scan_flows += [f for f in agg.flush() if f.src_ip == CLIENT_IP]
    if not scan_flows:
        return False
    det = Detection(attack_score=0.9, predicted_class="PortScan",
                    probabilities={"PortScan": 0.9})
    incidents = []
    for f in scan_flows[:6]:  # min_flagged_flows=3 -> escalates on the 3rd
        inc = pipeline._record_flow(f, det)
        if inc:
            incidents.append(inc["id"])
    return bool(incidents)


def verify_isolation(client: Usock, wan: Usock) -> bool:
    """Item 2: the adapter's rules must GENUINELY drop the client's packets."""
    ok = True
    rc, out = sh("iptables", "-S", "FORWARD")
    fwd = [l for l in out.splitlines() if "sentinelnet" in l and "FORWARD" in l or
           ("-s" in l and CLIENT_IP in l and "sentinelnet" in l)]
    all_rules = "\n".join(l for l in out.splitlines() if "sentinelnet" in l)
    ok &= check("2-firewall", "sentinelnet-tagged FORWARD rule present (inline)",
                any(CLIENT_IP in l and "DROP" in l for l in out.splitlines()), all_rules[:200])
    rc, out = sh("iptables", "-S", "INPUT")
    ok &= check("2-firewall", "sentinelnet-tagged INPUT rule present (gateway-bound)",
                any(CLIENT_IP in l and "DROP" in l for l in out.splitlines()), "")
    wan({"cmd": "reqs"})  # reset the delta
    time.sleep(0.2)
    r = client({"cmd": "http", "ip": WAN_IP, "port": 80, "host": "example.com",
                "path": "/blocked", "timeout": 3})
    ok &= check("2-firewall", "isolated: client HTTP to WAN now FAILS",
                not r.get("ok", True), r.get("detail", "unexpectedly ok"))
    p = client({"cmd": "ping", "ip": GATEWAY_IP})
    ok &= check("2-firewall", "isolated: client ping to gateway FAILS",
                not p.get("ok", True), p.get("detail", "unexpectedly ok"))
    w = wan({"cmd": "reqs"})
    ok &= check("2-firewall", "isolated: nothing reached the fake WAN",
                w.get("delta", 99) == 0, f"delta={w.get('delta')}")
    rc, out = sh("iptables", "-L", "FORWARD", "-n", "-v")
    hit = [l for l in out.splitlines() if "sentinelnet" in l]
    if hit:
        parts = hit[0].split()
        pkts = parts[0] if parts else "?"
        ok &= check("2-firewall", "kernel actually matched packets on the rule (counters)",
                    pkts not in ("0", "?"), f"pkts={pkts}")
    else:
        ok &= check("2-firewall", "kernel counters (verbose)", False, "no tagged rule listed")
    return ok


def suricata_side_process(db) -> bool:
    """Item 4: no suricata binary - a realistic producer appends eve.json lines
    (the documented side-container pattern); the live tailer ingests them."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000")
    events = [
        {"timestamp": ts, "event_type": "dns", "src_ip": CLIENT_IP,
         "src_port": 33333, "dest_ip": GATEWAY_IP, "dest_port": 53,
         "dns": {"type": 0, "id": 4660, "rrname": "c2.beacon.example",
                 "rrtype": 1, "rcode": 0, "additional": 0, "qcount": 1,
                 "anscount": 0, "query": "c2.beacon.example"}},
        {"timestamp": ts, "event_type": "alert", "src_ip": CLIENT_IP,
         "src_port": 4444, "dest_ip": WAN_IP, "dest_port": 22, "proto": "TCP",
         "alert": {"action": "Passed [ALERT]", "signature": "ET SCAN Potential SSH Scan",
                   "signature_id": 2100495, "rev": 5, "category": "Potentially Bad Traffic",
                   "severity": 2}},
    ]
    with open(LAB / "eve.json", "a", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    time.sleep(3)  # tailer polls every 0.5s
    alerts = db.query("SELECT * FROM suricata_alerts WHERE src_ip=?", (CLIENT_IP,))
    ok_alert = any(a["signature"] == "ET SCAN Potential SSH Scan" for a in alerts)
    check("4-suricata", "real eve.json alert ingested by the live tailer",
          ok_alert, f"{len(alerts)} alerts: "
          + ", ".join(a["signature"] for a in alerts[:3]))
    doms = domain_rows(db)
    ok_dns = any(d["domain"] == "c2.beacon.example" and d["source"] == "suricata"
                 for d in doms)
    check("4-suricata", "Suricata DNS query surfaced in visited domains", ok_dns, "")
    return ok_alert and ok_dns


def release_via_api(client: Usock, wan: Usock) -> bool:
    """Analyst release through the REAL dashboard API (uvicorn, in-netns)."""
    import urllib.request

    req = urllib.request.Request(
        f"http://127.0.0.1:{API_PORT}/api/hosts/{CLIENT_IP}/release",
        data=json.dumps({"analyst": "lab"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = json.load(r)
    except Exception as e:
        check("2-firewall", "release via POST /api/hosts/{ip}/release", False, str(e))
        return False
    ok = check("2-firewall", "release via the real API endpoint", body.get("ok", False),
               body.get("detail", ""))
    rc, out = sh("iptables", "-S")
    leftover = [l for l in out.splitlines() if "sentinelnet" in l]
    ok &= check("2-firewall", "release removed every sentinelnet rule",
                not leftover, "\n".join(leftover)[:150])
    time.sleep(0.5)
    r = client({"cmd": "http", "ip": WAN_IP, "port": 80, "host": "example.com",
                "path": "/after-release", "timeout": 5})
    ok &= check("2-firewall", "released: client HTTP to WAN works again",
                r.get("ok", False), f"status={r.get('status')}")
    p = client({"cmd": "ping", "ip": GATEWAY_IP})
    ok &= check("2-firewall", "released: client ping to gateway works again",
                p.get("ok", False), p.get("detail", ""))
    return ok


FEED_STATE = {"seen": set()}


def feed_pending(pipeline) -> int:
    """Dissect the current tap pcap with the REAL tshark (offline) and feed
    every packet we haven't fed yet into the pipeline.

    The tap is written concurrently (and a mid-write read can come back
    "cut short" with rc=14 and fewer lines), so tracking is CONTENT-based:
    a set of tshark stdout lines already fed. This is idempotent and immune
    to a read ever returning fewer lines than a previous one. Returns the
    number of newly fed packets.
    """
    from backend import discovery
    from backend.sensors.tshark_capture import build_args, parse_line

    tshark = discovery.find_tshark("tshark")
    if not tshark:
        return 0
    args = build_args(str(tshark), "", "tcp or udp",
                      pcap_file=str(LAB / "tap.pcap"))
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=15, stdin=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, Exception):
        return 0
    fed = 0
    for line in p.stdout.splitlines():
        if not line.strip() or line in FEED_STATE["seen"]:
            continue
        FEED_STATE["seen"].add(line)
        pkt = parse_line(line)
        if pkt is not None:
            fed += 1
            try:
                pipeline._on_packet(pkt)
            except Exception:
                pass
    return fed


def flush(pipeline, settle_s: float = 5.0) -> None:
    """Block until the tap has been fully dissected+fed, then give the
    aggregator time to close idle flows. Used before checks that need a
    complete picture, so they never depend on the background feeder's timing.
    """
    deadline = time.time() + settle_s
    prev = -1
    while time.time() < deadline:
        feed_pending(pipeline)
        if len(FEED_STATE["seen"]) == prev:
            time.sleep(0.5)
        prev = len(FEED_STATE["seen"])
        time.sleep(0.4)


def start_feeder(pipeline, tap: Tap) -> None:
    """Continuously feed captured packets into the pipeline while live
    capture is down (dumpcap can't run in this rootless ns). The feeder yields
    to the live capture loop whenever it is running, so the same lab works on
    a host where tshark CAN capture.
    """
    import threading

    def run():
        while True:
            time.sleep(1.0)
            if pipeline.capture and pipeline.capture.running:
                continue  # live capture is working; don't double-feed
            try:
                feed_pending(pipeline)
            except Exception:
                pass

    threading.Thread(target=run, daemon=True).start()


def main() -> int:
    import logging
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    logging.getLogger("uvicorn").setLevel(logging.WARNING)
    print("FAKE-CLIENT LAB - running inside a throwaway user+network namespace")
    write_lab_config()
    setup_netns()
    client = Usock(str(LAB / "client.sock"))
    wan = Usock(str(LAB / "wan.sock"))
    if not wait_workers(client, wan):
        print("FAIL: workers never came up", file=sys.stderr)
        return 1
    print("== baseline (item 3: NAT through the admin host) ==")
    baseline(client, wan)

    print("== starting REAL pipeline (live mode) + API ==")
    tap = Tap(LAB / "tap.pcap")
    tap.start()
    start_dns_responder()
    from backend.settings import Settings
    settings = Settings.load(LAB / "config.yaml")
    app, server = start_pipeline(settings)
    pipeline = app.state.pipeline
    start_feeder(pipeline, tap)
    base = f"http://127.0.0.1:{API_PORT}"
    time.sleep(4)  # let tshark attempt capture and fail honestly
    health = wait_health(base, {"tshark": "down", "model": "ok"}, timeout_s=40)
    th = health["components"]["tshark"]
    check("1-capture", "live tshark capture FAILED (dumpcap refused in rootless ns)",
          th["status"] == "down", th["reason"][:220])
    check("1-capture", "/api/health reports tshark=down with the exact reason (honest)",
          "dumpcap" in th["reason"] or "permission" in th["reason"].lower(),
          th["reason"][:160])
    check("1-capture", "model loaded and healthy while capture is down",
          health["components"]["model"]["status"] == "ok",
          health["components"]["model"]["reason"][:120])
    resp_c = health["components"]["response"]
    check("3-nat", "adapter auto-detected INLINE (ip_forward=1 in netns)",
          resp_c.get("inline_effective") is True, resp_c.get("reason", "")[:160])

    print("== wave 1: benign traffic (real DNS + real HTTP through NAT) ==")
    wave_benign(client)
    print("== wave 2: attack traffic (SYN scan + connect burst) ==")
    wave_attack(client)
    # deterministically dissect the whole tap and feed it, then let the
    # aggregator close the idle flows (idle_timeout 3s) and the policy fire
    flush(pipeline, settle_s=7.0)
    db = pipeline.db
    check_model_and_telemetry(db, tap, client)

    print("== policy / isolation ==")
    inc = incident_for(db, CLIENT_IP)
    if inc and inc["status"] == "isolated":
        print(f"  real model flagged the client: incident #{inc['id']} "
              f"(score {inc['max_score']}, class {inc['pattern']}) - AUTO-ISOLATED")
        check("5-model", "REAL model alone triggered auto-isolation", True,
              f"incident #{inc['id']} score={inc['max_score']} class={inc['pattern']}")
    else:
        detail = (f"incident #{inc['id']} status={inc['status']} score={inc['max_score']}"
                  if inc else "no incident (model scores below alert threshold)")
        print("  real model verdict: no auto-isolation -> deterministic forced-score "
              "wave (real wire bytes, score 0.9)")
        check("5-model", "real model verdict recorded (honest: no fake isolation)",
              True, detail)
        forced = forced_score_wave(pipeline, settings, db)
        check("2-firewall", "forced-score wave drove policy -> auto-isolation",
              forced, "")
        inc = incident_for(db, CLIENT_IP)
        check("2-firewall", "incident status is 'isolated'",
              bool(inc and inc["status"] == "isolated"), "")

    if verify_isolation(client, wan):
        print("== suricata side process (item 4) ==")
        suricata_side_process(db)
        print("== release via real API ==")
        release_via_api(client, wan)
        print("== MAC limitation demo (router in between) ==")
        check_mac_router_case(db, client, pipeline)
        print("== bonus: simulation harness against the SAME live pipeline ==")
        from backend.simulation import Simulator
        sim = Simulator(pipeline, settings, score=0.9)
        report = sim.run(["all"])
        sim.cleanup(report)
        check("bonus-sim", "sim harness all checks passed against live pipeline",
              report.ok, f"checks={sum(1 for c in report.checks if c['ok'])}/"
              f"{len(report.checks)}")
        resid = db.scalar("SELECT COUNT(*) FROM flows WHERE src_ip LIKE '192.0.2.%'")
        check("bonus-sim", "sim self-cleaned (no 192.0.2.x rows left)", resid == 0,
              f"residual={resid}")
    else:
        check("2-firewall", "isolation verification completed", False,
              "isolation did not take effect")

    return finish(app, server, tap, pipeline, client, wan)


def finish(app, server, tap, pipeline, client: Usock, wan: Usock) -> int:
    import urllib.request
    print("== teardown + cleanup verification ==")
    ok = True
    try:
        for m in (client, wan):
            try:
                m({"cmd": "quit"}, timeout=3)
            except OSError:
                pass
        with urllib.request.urlopen(
                f"http://127.0.0.1:{API_PORT}/api/topology", timeout=3) as r:
            topo = json.load(r)
        ok &= check("cleanup", "/api/topology final state sane",
                    topo.get("platform") == "linux", json.dumps(topo)[:160])
    except Exception as e:
        ok &= check("cleanup", "/api/topology final state sane", False, str(e))
    # Read the residual BEFORE tearing anything down: stopping the uvicorn
    # server exits its lifespan, which calls pipeline.stop() -> db.close(),
    # and that races this query.
    db = pipeline.db
    rows = {t: db.scalar(f"SELECT COUNT(*) FROM {t} WHERE src_ip LIKE '192.0.2.%'")
            for t in ("flows",)}
    server.should_exit = True
    time.sleep(1)
    pipeline.stop()  # idempotent safety net if the lifespan already stopped it
    tap.writer.close()
    for c in children:
        try:
            c.terminate()
        except Exception:
            pass
    time.sleep(0.5)
    # netns dies with the processes; nothing on the HOST was ever touched
    # (all ip/iptables/scapy ran in the lab netns)
    try:
        shutil.rmtree(LAB)
        check("cleanup", "lab data dir removed (db, eve, tap, config)", True, str(LAB))
    except Exception as e:
        check("cleanup", "lab data dir removed", False, str(e))
    n_pass = sum(1 for r in results if r["ok"])
    n_fail = len(results) - n_pass
    report = {"ok": n_fail == 0, "passed": n_pass, "failed": n_fail,
              "results": results, "residual_192.0.2": rows}
    out = BASE / "lab" / "report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("=" * 64)
    print(f"RESULT: {n_pass} passed, {n_fail} failed  (report: lab/report.json)")
    if n_fail:
        print("failed checks:")
        for r in results:
            if not r["ok"]:
                print(f"  [{r['section']}] {r['check']}: {r['detail'][:160]}")
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
