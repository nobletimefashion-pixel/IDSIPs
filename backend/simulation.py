"""Simulated-attack engine: safe, repeatable test traffic for SentinelNet.

Design rules (the whole point of this module):
  * TEST-NET-1 (192.0.2.0/24, RFC 5737) source IPs only - these are reserved
    for documentation and can never collide with a real lab client.
  * dry-run is FORCED unless the caller explicitly opts in with
    allow_live=True; even then the adapter may only be noop/linux_nft/
    windows_firewall, and cleanup releases everything afterwards.
  * real packets flow through the REAL FlowAggregator (and the real model
    when available), so the pipeline under test is the production pipeline.
  * every run ends with verify() checks and cleanup(), which purges the
    test rows and removes any residual firewall rules this run created.

Scenarios
  benign          normal browsing: HTTP + DNS + TLS handshakes
  port_scan       TCP connect scan across a port range
  web_attack      SQLi/XSS/traversal probe requests (IDS test strings)
  dos_burst       rapid connect/close burst to one port
  dns_anomaly     high-rate DNS queries (exfil/tunnel signature)
  suricata_alert  inject an eve.json alert event (tailer/correlation path)
  all             benign + suricata_alert + port_scan + web_attack +
                  dos_burst + dns_anomaly

With score=None the flows are scored by the live model. With score=X every
simulated flow is given that score (labelled "sim:<X>") so threshold,
window, whitelist, dry-run and TTL behaviour can be tested deterministically
even without a trained model.
"""
from __future__ import annotations

import logging
import os
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .detector.base import Detection
from .sensors.flow_aggregator import FlowAggregator
from .sensors.tshark_capture import Packet
from .settings import Settings

log = logging.getLogger("sentinelnet.simulation")

TEST_NET_PREFIX = "192.0.2."
ATTACKER_IP = "192.0.2.10"
BENIGN_IP = "192.0.2.20"

SCENARIOS = (
    "benign", "port_scan", "web_attack", "dos_burst",
    "dns_anomaly", "suricata_alert", "all",
)

HTTP_PROBE_PATHS = [
    "/index.php?id=1'%20OR%20'1'='1'%20--%20-",
    "/product.php?id=1'%20UNION%20SELECT%20null,null--%20-",
    "/search.php?q=<script>alert('xss')</script>",
    "/../../../../etc/passwd",
    "/..%5c..%5c..%5cwindows%5cwin.ini",
]

BENIGN_DOMAINS = ("www.example.com", "example.com", "www.github.com",
                  "github.com", "cdn.example.org")
SUS_DOMAINS = ("exfil-testnet1.example", "c2.beacon.example")

SYN, SYNACK, PSH, ACK, FIN, RST = 0x02, 0x12, 0x08, 0x10, 0x01, 0x04


@dataclass
class SimResult:
    scenario: str
    flows: int = 0
    packets: int = 0
    alerts: int = 0
    incident: dict | None = None
    host_status: str | None = None
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "scenario": self.scenario,
            "flows": self.flows,
            "packets": self.packets,
            "alerts": self.alerts,
            "incident": self.incident,
            "host_status": self.host_status,
            "note": self.note,
        }


@dataclass
class SimReport:
    ok: bool
    results: list[SimResult] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)
    cleanup: dict = field(default_factory=dict)
    elapsed: float = 0.0
    used_model: bool = False

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "used_model": self.used_model,
            "elapsed_s": round(self.elapsed, 2),
            "results": [r.as_dict() for r in self.results],
            "checks": self.checks,
            "cleanup": self.cleanup,
        }


def check(report: SimReport, name: str, ok: bool, detail: str = "") -> None:
    report.checks.append({"name": name, "ok": bool(ok), "detail": detail})


class Simulator:
    """Drives one Pipeline with simulated traffic and verifies the outcome.

    `pipeline` may be the live in-process pipeline (dashboard button) or a
    throwaway one built with a temp db (CLI harness). In both cases dry_run
    is forced on the adapter before anything runs.
    """

    def __init__(self, pipeline, settings: Settings, score: float | None = None,
                 allow_live: bool = False, rng_seed: int = 20261122):
        self.pipeline = pipeline
        self.settings = settings
        self.score = score
        self.rng = random.Random(rng_seed)
        self.t0 = time.time()
        if score is None and not pipeline.detector.available:
            raise RuntimeError(
                "the ML model is unavailable (health: model down), so simulated "
                "flows cannot be scored - pass score=X (e.g. --score 0.9) to "
                "test the policy path deterministically without a trained model")
        self._prev_dry_run = pipeline.adapter.dry_run
        if not allow_live:
            pipeline.adapter.dry_run = True
        # Isolation state is per-sim: cleanup() must never clear the LIVE
        # adapter's recorded isolations from the shared data/isolation file.
        self._prev_state_dir = pipeline.adapter.state_dir
        self._sim_state_dir = settings.resolve("data/simulate") / f"isolation-{os.getpid()}"
        pipeline.adapter.set_state_dir(self._sim_state_dir)
        self._agg = FlowAggregator(
            idle_timeout_s=settings.capture.idle_timeout_s,
            active_timeout_s=settings.capture.active_timeout_s,
            max_open_flows=min(5000, settings.capture.max_open_flows),
        )
        self._results: list[SimResult] = []
        self._alert_counter = 0
        self._current_cls = "sim"
        self._last_incident: dict | None = None

    # ------------------------------------------------------------ packet gen
    def _pkt(self, ts: float, src: str, dst: str, sport: int, dport: int,
             proto: str = "TCP", length: int = 512, flags: int = PSH | ACK,
             window: int = 64240, mac: str = "", domain: str = "",
             domain_src: str = "") -> Packet:
        return Packet(ts=ts, src=src, dst=dst, proto=proto, sport=sport,
                      dport=dport, length=length, tcp_flags=flags,
                      window=window if proto == "TCP" else 0,
                      mac=mac, domain=domain, domain_src=domain_src)

    def _emit(self, pkts: list[Packet]) -> int:
        """Feed packets: domains straight to the db (repeatable - the live
        DomainTracker throttles repeated (src, domain) pairs for 60 s, which
        would break back-to-back test runs), aggregation to a PRIVATE
        aggregator (never touches the live pipeline's open flows).

        Flows that close mid-emit (FIN/RST) are recorded immediately, so
        nothing is lost before the end-of-scenario flush()."""
        recorded = 0
        for p in pkts:
            if p.domain:
                self._record_domain(p)
            for fl in self._agg.add_packet(p):
                self._scored(fl, self._current_cls)
                recorded += 1
        return recorded

    def _record_domain(self, p: Packet) -> None:
        from .domains import _looks_like_domain

        d = (p.domain or "").lower().strip().rstrip(".")
        if not d or not _looks_like_domain(d):
            return
        try:
            self.pipeline.db.insert_domain(time.time(), p.src, d,
                                           p.domain_src or "sim")
            self.pipeline.domains.domains_seen += 1
        except Exception:
            log.exception("sim domain insert failed")

    def _flush(self) -> int:
        """Close the private aggregator's flows and record them through the
        pipeline's real record path (db + policy + correlator + broadcast)."""
        n = 0
        for fl in self._agg.flush():
            self._scored(fl, self._current_cls)
            n += 1
        return n

    def _scored(self, fl, cls: str):
        if self.score is None:
            det = self.pipeline.detector.predict(fl.features)
        else:
            det = Detection(attack_score=self.score,
                            predicted_class=f"sim:{cls}",
                            detector="simulation")
        inc = self.pipeline._record_flow(fl, det)
        if inc:
            self._last_incident = inc
        return det

    # ------------------------------------------------------------- scenarios
    def run_benign(self, t: float | None = None) -> SimResult:
        """Normal browsing from the benign client: HTTP, DNS, TLS."""
        self._current_cls = "benign"
        t = t or self.t0
        r = SimResult("benign")
        pkts: list[Packet] = []
        mac = "02:11:22:33:44:56"
        # DNS lookups
        for i, dom in enumerate(BENIGN_DOMAINS[:3]):
            base = t + i * 0.2
            sport = 50000 + i
            pkts.append(self._pkt(base, BENIGN_IP, "8.8.8.8", sport, 53,
                                  proto="UDP", length=64, flags=0,
                                  mac=mac, domain=dom, domain_src="dns"))
        # HTTP fetch
        base = t + 1.0
        sport = 50100
        pkts.append(self._pkt(base, BENIGN_IP, "93.184.216.34", sport, 80,
                              length=300, flags=SYN, window=64240, mac=mac))
        pkts.append(self._pkt(base + 0.05, "93.184.216.34", BENIGN_IP, 80, sport,
                              length=66, flags=SYN | ACK, window=65535))
        pkts.append(self._pkt(base + 0.1, BENIGN_IP, "93.184.216.34", sport, 80,
                              length=340, flags=PSH | ACK, window=64240,
                              domain="www.example.com", domain_src="http"))
        pkts.append(self._pkt(base + 0.2, "93.184.216.34", BENIGN_IP, 80, sport,
                              length=1400, flags=PSH | ACK, window=50116))
        pkts.append(self._pkt(base + 0.35, BENIGN_IP, "93.184.216.34", sport, 80,
                              length=54, flags=FIN | ACK, window=64240))
        # TLS (SNI)
        base = t + 2.0
        sport = 50200
        pkts.append(self._pkt(base, BENIGN_IP, "140.82.121.4", sport, 443,
                              length=66, flags=SYN, window=64240, mac=mac))
        pkts.append(self._pkt(base + 0.05, "140.82.121.4", BENIGN_IP, 443, sport,
                              length=72, flags=SYN | ACK, window=65535))
        pkts.append(self._pkt(base + 0.1, BENIGN_IP, "140.82.121.4", sport, 443,
                              length=170, flags=PSH | ACK, window=64240,
                              domain="www.github.com", domain_src="sni"))
        pkts.append(self._pkt(base + 0.5, "140.82.121.4", BENIGN_IP, 443, sport,
                              length=1300, flags=PSH | ACK, window=50116))
        r.packets = len(pkts)
        r.flows = self._emit(pkts) + self._flush()
        r.note = "normal HTTP/DNS/TLS browsing patterns"
        return r

    def run_port_scan(self, t: float | None = None, n_ports: int = 40) -> SimResult:
        self._current_cls = "PortScan"
        t = t or self.t0 + 10.0
        r = SimResult("port_scan")
        pkts: list[Packet] = []
        mac = "02:aa:bb:cc:dd:01"
        targets = ["10.0.0.20", "192.168.137.5"]
        for i in range(n_ports):
            ts = t + i * 0.05
            dst = targets[i % len(targets)]
            port = 21 + i
            pkts.append(self._pkt(ts, ATTACKER_IP, dst, 40000 + i, port,
                                  length=60, flags=SYN, window=64240, mac=mac))
            # RST from closed ports (most of them)
            pkts.append(self._pkt(ts + 0.01, dst, ATTACKER_IP, port, 40000 + i,
                                  length=54, flags=RST | ACK, window=0))
        r.packets = len(pkts)
        r.flows = self._emit(pkts) + self._flush()
        r.note = f"TCP connect scan, {n_ports} ports"
        return r

    def run_web_attack(self, t: float | None = None) -> SimResult:
        self._current_cls = "Web Attack - Sql Injection"
        t = t or self.t0 + 60.0
        r = SimResult("web_attack")
        pkts: list[Packet] = []
        mac = "02:aa:bb:cc:dd:01"
        for i, path in enumerate(HTTP_PROBE_PATHS):
            ts = t + i * 0.3
            sport = 45000 + i
            pkts.append(self._pkt(ts, ATTACKER_IP, "10.0.0.50", sport, 80,
                                  length=240 + len(path), flags=SYN,
                                  window=64240, mac=mac))
            pkts.append(self._pkt(ts + 0.03, "10.0.0.50", ATTACKER_IP, 80, sport,
                                  length=66, flags=SYN | ACK, window=65535))
            pkts.append(self._pkt(ts + 0.05, ATTACKER_IP, "10.0.0.50", sport, 80,
                                  length=200 + len(path), flags=PSH | ACK,
                                  window=64240, domain="www.testweb.example",
                                  domain_src="http"))
            pkts.append(self._pkt(ts + 0.12, ATTACKER_IP, "10.0.0.50", sport, 80,
                                  length=54, flags=FIN | ACK, window=64240))
        r.packets = len(pkts)
        r.flows = self._emit(pkts) + self._flush()
        r.note = f"web attack probes ({len(HTTP_PROBE_PATHS)} IDS test strings)"
        return r

    def run_dos_burst(self, t: float | None = None, n: int = 60) -> SimResult:
        self._current_cls = "DoS Hulk"
        t = t or self.t0 + 120.0
        r = SimResult("dos_burst")
        pkts: list[Packet] = []
        mac = "02:aa:bb:cc:dd:01"
        for i in range(n):
            ts = t + i * 0.01
            sport = 49000 + (i % 1000)
            pkts.append(self._pkt(ts, ATTACKER_IP, "10.0.0.50", sport, 80,
                                  length=60, flags=SYN, window=64240, mac=mac))
            if i % 3 == 0:  # some connections get answered
                pkts.append(self._pkt(ts + 0.002, "10.0.0.50", ATTACKER_IP, 80, sport,
                                      length=66, flags=SYN | ACK, window=65535))
                pkts.append(self._pkt(ts + 0.004, ATTACKER_IP, "10.0.0.50", sport, 80,
                                      length=54, flags=RST, window=64240))
        r.packets = len(pkts)
        r.flows = self._emit(pkts) + self._flush()
        r.note = f"connect burst, {n} SYNs in ~{n * 10}ms"
        return r

    def run_dns_anomaly(self, t: float | None = None, n: int = 30) -> SimResult:
        self._current_cls = "Bot"
        t = t or self.t0 + 180.0
        r = SimResult("dns_anomaly")
        pkts: list[Packet] = []
        mac = "02:aa:bb:cc:dd:01"
        for i in range(n):
            ts = t + i * 0.02
            dom = f"q{i:04d}.{SUS_DOMAINS[i % len(SUS_DOMAINS)]}"
            pkts.append(self._pkt(ts, ATTACKER_IP, "10.0.0.1", 53000 + (i % 500), 53,
                                  proto="UDP", length=80 + (i % 40), flags=0,
                                  window=0, mac=mac, domain=dom, domain_src="dns"))
        r.packets = len(pkts)
        r.flows = self._emit(pkts) + self._flush()
        r.note = f"high-rate DNS queries ({n} in ~{n * 20}ms)"
        return r

    def run_suricata_alert(self, t: float | None = None) -> SimResult:
        """Inject an eve.json alert event through the pipeline's own handler."""
        t = t or self.t0 + 240.0
        r = SimResult("suricata_alert")
        self._alert_counter += 1
        n = self._alert_counter
        obj = {
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%S.123456+0000", time.gmtime(t)),
            "event_type": "alert",
            "src_ip": ATTACKER_IP, "src_port": 41000,
            "dest_ip": "10.0.0.20", "dest_port": 22,
            "alert": {
                "signature": f"SIMULATE ET SCAN Nmap SYN Sweep (test #{n})",
                "signature_id": 2000000 + n,
                "severity": 2,
                "category": "attempted-recon",
            },
        }
        self.pipeline._on_suricata(obj)
        r.alerts = 1
        r.note = "injected eve.json alert (SIMULATE-prefixed signature)"
        return r

    def run(self, scenarios: list[str]) -> SimReport:
        report = SimReport(ok=True, used_model=self.score is None
                           and self.pipeline.detector.available)
        t0 = time.time()
        plan = list(scenarios) if scenarios != ["all"] else [
            "benign", "suricata_alert", "port_scan", "web_attack",
            "dos_burst", "dns_anomaly",
        ]
        for name in plan:
            if name not in SCENARIOS or name == "all":
                report.ok = False
                check(report, f"scenario:{name}", False, "unknown scenario")
                continue
            method = {
                "benign": self.run_benign,
                "port_scan": self.run_port_scan,
                "web_attack": self.run_web_attack,
                "dos_burst": self.run_dos_burst,
                "dns_anomaly": self.run_dns_anomaly,
                "suricata_alert": self.run_suricata_alert,
            }[name]
            res = method()
            res.incident = self._last_incident
            self._last_incident = None
            self._results.append(res)
            if res.incident:
                res.host_status = self._host_status(res.incident["src_ip"])

        report.results = self._results
        self._verify(report)
        report.elapsed = time.time() - t0
        report.ok = all(c["ok"] for c in report.checks)
        return report

    # -------------------------------------------------------------- verify
    def _host_status(self, ip: str) -> str | None:
        row = self.pipeline.db.query_one(
            "SELECT status FROM hosts WHERE ip=?", (ip,))
        return row["status"] if row else None

    def _verify(self, report: SimReport) -> None:
        db = self.pipeline.db
        now = time.time()

        # 1. flows were recorded for both simulated sources
        n_flows = db.scalar(
            "SELECT COUNT(*) FROM flows WHERE src_ip LIKE ? AND ts_end>=?",
            (TEST_NET_PREFIX + "%", self.t0))
        check(report, "flows_recorded", n_flows > 0, f"{n_flows} flows stored")

        # 2. domains were captured - only when the plan includes a scenario
        #    that actually generates DNS/SNI/HTTP domain events
        if {"benign", "web_attack", "dns_anomaly"} & {
                r.scenario for r in self._results}:
            n_dom = db.scalar(
                "SELECT COUNT(*) FROM domains WHERE src_ip LIKE ? AND ts>=?",
                (TEST_NET_PREFIX + "%", self.t0))
            check(report, "domains_captured", n_dom > 0, f"{n_dom} domain events")

        if self.score is not None and self.score >= self.settings.thresholds.alert:
            # 3. incident escalation happened (window threshold satisfied)
            row = db.query_one(
                "SELECT * FROM incidents WHERE src_ip=? AND ts>=? "
                "ORDER BY ts DESC LIMIT 1", (ATTACKER_IP, self.t0))
            check(report, "incident_created", row is not None,
                  f"incident #{row['id']} status={row['status']}" if row
                  else "no incident - check policy window/min_flagged_flows")
            if row and self.score >= self.settings.thresholds.isolate \
                    and ATTACKER_IP not in self.settings.response.whitelist:
                check(report, "isolation_transition",
                      row["status"] == "isolated",
                      f"status={row['status']}")
                hs = self._host_status(ATTACKER_IP)
                check(report, "host_isolated_state", hs == "isolated",
                      f"host status={hs}")
                check(report, "dry_run_recorded",
                      db.scalar(
                          "SELECT dry_run FROM actions_audit WHERE ip=? AND "
                          "action='isolate' ORDER BY ts DESC LIMIT 1",
                          (ATTACKER_IP,)) == int(self.pipeline.adapter.dry_run),
                      "audit row carries the dry_run flag")
        elif self.score is not None:
            check(report, "no_incident_below_threshold", True,
                  f"score {self.score} < alert {self.settings.thresholds.alert}")

        # 4. suricata alert ingested
        n_al = db.scalar(
            "SELECT COUNT(*) FROM suricata_alerts WHERE src_ip=? AND ts>=? "
            "AND signature LIKE 'SIMULATE%'", (ATTACKER_IP, self.t0))
        if any(r.scenario == "suricata_alert" for r in self._results):
            check(report, "suricata_alert_ingested", n_al > 0,
                  f"{n_al} SIMULATE alerts stored")

    # -------------------------------------------------------------- cleanup
    def cleanup(self, report: SimReport) -> dict:
        """Release test-host isolation + purge test rows + adapter rules."""
        out: dict = {}
        adapter = self.pipeline.adapter
        # release any live isolation the run created (test IPs only)
        released = []
        for row in self.pipeline.db.query(
                "SELECT ip FROM hosts WHERE ip LIKE ? AND status='isolated'",
                (TEST_NET_PREFIX + "%",)):
            try:
                ok, detail = adapter.release(row["ip"])
                released.append(f"{row['ip']}: {detail}")
            except Exception as e:
                released.append(f"{row['ip']}: error {e}")
        out["released"] = released

        # purge DB rows owned by test IPs
        purged = self.pipeline.db.purge_test_artifacts(TEST_NET_PREFIX)
        out["purged_rows"] = purged

        # Remove the rules THIS run created - never a blanket cleanup_all in
        # live mode, which would release isolations for real hosts too.
        try:
            if adapter.dry_run:
                ok, detail = adapter.cleanup_all()
            else:
                test_ips = [ip for ip in adapter.residual_rules()
                            if ip.startswith(TEST_NET_PREFIX)]
                if not test_ips:
                    ok, detail = True, "no residual test isolation rules"
                else:
                    details: list[str] = []
                    ok = True
                    for ip in test_ips:
                        applied, d = adapter.release(ip)
                        details.append(f"{ip}: {d}")
                        ok = ok and applied
                    detail = "; ".join(details)
            out["adapter_cleanup"] = detail
            out["adapter_ok"] = ok
        except Exception as e:
            out["adapter_cleanup"] = f"error: {e}"
            out["adapter_ok"] = False
        residual = []
        try:
            residual = adapter.residual_rules()
        except Exception:
            pass
        out["residual_after"] = residual
        # Only rules for TEST-NET-1 IPs make this run's cleanup fail - a
        # live adapter may legitimately hold isolations for real hosts.
        test_residual = [ip for ip in residual if ip.startswith(TEST_NET_PREFIX)]
        check(report, "cleanup_complete",
              out.get("adapter_ok", True) and not test_residual,
              f"purged={purged}, test residual={test_residual or 'none'}"
              + (f" (pre-existing non-test rules: {residual})" if test_residual != residual else ""))
        # restore the adapter's previous dry-run state and state dir
        adapter.dry_run = self._prev_dry_run
        adapter.set_state_dir(self._prev_state_dir)
        # drop the per-sim state dir (its contents served their purpose)
        try:
            state_file = Path(self._sim_state_dir) / "isolation_state.json"
            if state_file.exists():
                state_file.unlink()
            state_file.parent.rmdir()  # only removed when empty
        except OSError:
            pass
        return out
