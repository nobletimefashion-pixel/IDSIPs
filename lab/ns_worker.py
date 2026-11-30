#!/usr/bin/env python3
"""Namespace worker for the fake-client lab.

Runs INSIDE its own network namespace (launched via `unshare -n`), waits for
the orchestrator to move one veth endpoint in, configures it, then serves
commands over a unix socket. Two roles:

  client - the fake monitored client (192.168.137.10): real-socket HTTP/DNS
           plus scapy-crafted port scans / spoofed-MAC frames.
  wan    - the fake "internet" side (203.0.113.10): a tiny HTTP server that
           counts the requests that actually reach it.

Usage: python ns_worker.py <client|wan> <sockpath> <ifname> <addr/prefix> <gw>
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time


def sh(*args: str) -> str:
    p = subprocess.run(list(args), capture_output=True, text=True)
    return (p.stdout + p.stderr).strip()


def wait_interface(ifname: str, timeout_s: float = 15.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        out = sh("ip", "link", "show", ifname)
        if "state" in out or "UP" in out or "LOWER_UP" in out:
            return True
        time.sleep(0.1)
    return False


def make_dns_response(raw: bytes) -> bytes | None:
    """Minimal DNS A-record responder (returns response for `raw` query)."""
    try:
        import scapy.all as sc
        pkt = sc.IP(raw)
        if "UDP" not in pkt or "DNS" not in pkt:
            return None
        dns = pkt[sc.DNS]
        if dns.qr != 0 or dns.qd is None:
            return None
        qname = dns.qd.qname.decode()
        return (
            sc.IP(dst=pkt[sc.IP].src, src=pkt[sc.IP].dst) /
            sc.UDP(sport=53, dport=pkt[sc.UDP].dport) /
            sc.DNS(id=dns.id, qr=1, qdcount=1, ancount=1,
                   qd=sc.DNSQR(qname=qname, qtype="A"),
                   an=sc.DNSRR(rrname=qname, type="A", rdata="203.0.113.10"))
        )
    except Exception:
        return None


class Worker:
    def __init__(self, role: str, sock: str, ifname: str, addr: str, gw: str):
        self.role, self.sock, self.ifname, self.addr, self.gw = role, sock, ifname, addr, gw
        self.req_total = 0
        self.req_reported = 0
        self._stop = False
        self.threads: list[threading.Thread] = []

    # ------------------------------------------------------------- lifecycle
    def setup(self) -> None:
        if not wait_interface(self.ifname):
            print(f"[{self.role}] interface {self.ifname} never appeared", file=sys.stderr)
            sys.exit(1)
        sh("ip", "link", "set", self.ifname, "up")
        sh("ip", "addr", "replace", self.addr, "dev", self.ifname)
        if self.role == "client":
            sh("ip", "link", "set", self.ifname, "address", "aa:bb:cc:dd:ee:ff")
            sh("ip", "route", "replace", "default", "via", self.gw)
        else:  # wan: replies route back through the admin gateway
            sh("ip", "route", "replace", "192.168.137.0/24", "via", self.gw)

    def serve(self) -> None:
        try:
            os.unlink(self.sock)
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock)
        srv.listen(8)
        if self.role == "wan":
            self._start_http()
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            while True:
                line = b""
                try:
                    while not line.endswith(b"\n"):
                        b = conn.recv(1)
                        if not b:
                            break
                        line += b
                except OSError:
                    break
                if not line:
                    break
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                try:
                    reply = self.cmd(msg)
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except Exception as e:  # a bad command must not kill the worker
                    try:
                        conn.sendall(json.dumps(
                            {"ok": False,
                             "detail": f"{type(e).__name__}: {e}"}).encode() + b"\n")
                    except OSError:
                        break
                if msg.get("cmd") == "quit":
                    break
            try:
                conn.close()
            except OSError:
                pass

    def _start_http(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        w = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"SentinelNet fake WAN - request received\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                w.req_total += 1

            def log_message(self, *a):  # silence
                pass

        httpd = ThreadingHTTPServer(("203.0.113.10", 80), H)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        self.threads.append(t)

    # ------------------------------------------------------------- commands
    def cmd(self, msg: dict) -> dict:
        c = msg.get("cmd")
        if c == "ping":
            p = subprocess.run(["ping", "-c", "1", "-W", "2", msg["ip"]],
                               capture_output=True, text=True)
            return {"ok": p.returncode == 0, "detail": p.stdout.strip().splitlines()[-1]
                    if p.stdout.strip() else p.stderr.strip()[:120]}
        if c == "reach":
            ip, port, tmo = msg["ip"], int(msg.get("port", 80)), float(msg.get("timeout", 3))
            s = socket.socket()
            s.settimeout(tmo)
            try:
                s.connect((ip, port))
                s.close()
                return {"ok": True}
            except Exception as e:
                return {"ok": False, "detail": f"{type(e).__name__}: {e}"}
        if c == "http":
            import http.client
            ip, port = msg["ip"], int(msg.get("port", 80))
            t0 = time.time()
            try:
                conn = http.client.HTTPConnection(ip, port, timeout=float(msg.get("timeout", 4)))
                conn.request("GET", msg.get("path", "/"),
                             headers={"Host": msg.get("host", "example.com"),
                                      "User-Agent": "FakeClient/1.0"})
                r = conn.getresponse()
                body = r.read()
                return {"ok": r.status == 200, "status": r.status,
                        "elapsed_ms": int((time.time() - t0) * 1000),
                        "bytes": len(body)}
            except Exception as e:
                return {"ok": False, "detail": f"{type(e).__name__}: {e}"}
        if c == "dns":
            import scapy.all as sc
            pkt = (sc.Ether() / sc.IP(src="192.168.137.10", dst=self.gw) /
                   sc.UDP(sport=33333, dport=53) /
                   sc.DNS(id=0x1234, qd=sc.DNSQR(qname=msg["qname"], qtype="A")))
            sc.sendp(pkt, iface=self.ifname, verbose=0)
            return {"ok": True}
        if c == "scan":
            import scapy.all as sc
            ports = msg["ports"]
            for i, p in enumerate(ports):
                pkt = (sc.Ether() /
                       sc.IP(src="192.168.137.10", dst=msg.get("dst", "203.0.113.10"), ttl=64) /
                       sc.TCP(sport=4444 + i, dport=int(p), flags="S"))
                sc.sendp(pkt, iface=self.ifname, verbose=0)
                time.sleep(0.05)
            return {"ok": True, "scanned": len(ports)}
        if c == "burst":
            n, port, dst = int(msg.get("n", 30)), int(msg.get("port", 80)), msg.get("dst", "203.0.113.10")
            done = 0
            for _ in range(n):
                s = socket.socket()
                s.settimeout(1.0)
                try:
                    s.connect((dst, port))
                    s.close()
                    done += 1
                except Exception:
                    pass
            return {"ok": True, "connected": done}
        if c == "routermac":
            import scapy.all as sc
            pkt = (sc.Ether(src=msg["mac"], dst="ff:ff:ff:ff:ff:ff") /
                   sc.IP(src=msg["src_ip"], dst=msg.get("dst", "203.0.113.10")) /
                   sc.UDP(sport=55555, dport=int(msg.get("port", 12345))))
            sc.sendp(pkt, iface=self.ifname, verbose=0)
            return {"ok": True}
        if c == "routeget":
            return {"ok": True, "route": sh("ip", "route", "get", msg["ip"])}
        if c == "reqs":  # wan: delta of HTTP requests actually received
            d = self.req_total - self.req_reported
            self.req_reported = self.req_total
            return {"ok": True, "delta": d, "total": self.req_total}
        if c == "ns":
            return {"ok": True, "ns": os.readlink("/proc/self/ns/net"),
                    "self": os.readlink("/proc/self/ns/user")}
        return {"ok": False, "detail": f"unknown cmd {c}"}


def main() -> None:
    if len(sys.argv) != 6:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    role, sock, ifname, addr, gw = sys.argv[1:6]
    if role not in ("client", "wan"):
        sys.exit(2)
    w = Worker(role, sock, ifname, addr, gw)
    w.setup()
    w.serve()


if __name__ == "__main__":
    main()
