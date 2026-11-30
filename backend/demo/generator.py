"""Synthetic traffic for `--demo` (no sensors, no model needed).

Everything it writes is DEMO DATA: scores are invented, not model output.
The UI must show the "Demo data" badge whenever this generator is running.
"""
from __future__ import annotations

import logging
import random
import threading
import time

from ..db import Database
from ..detector.base import Detection
from ..policy import PolicyEngine
from ..sensors.flow_aggregator import ClosedFlow
from ..settings import Settings

log = logging.getLogger("sentinelnet.demo")

# Attacker profiles. Weight ~= number of flagged flows in the last 24h,
# roughly matching the approved design's "Top source IPs" chart.
ATTACKERS = [
    {"ip": "10.0.0.14", "cls": "Port scan", "score": 0.94, "weight": 412,
     "host": "LAB-PC14", "user": "CORP\\dave", "sig": "ET SCAN Nmap SYN Sweep"},
    {"ip": "10.0.0.31", "cls": "Brute force", "score": 0.88, "weight": 318,
     "host": "WS-031", "user": "CORP\\bob", "sig": "ET SCAN Potential SSH Brute Force"},
    {"ip": "10.0.0.52", "cls": "DoS / DDoS", "score": 0.76, "weight": 276,
     "host": "WS-052", "user": "CORP\\carol", "sig": "ET DOS Possible SYN Flood"},
    {"ip": "10.0.0.22", "cls": "Other", "score": 0.64, "weight": 154,
     "host": "WS-022", "user": "CORP\\alice", "sig": "ET INFO DNS Query to Suspicious Domain"},
    {"ip": "10.0.0.8", "cls": "Exfiltration", "score": 0.41, "weight": 97,
     "host": "FILE-SRV-08", "user": "CORP\\svc_backup", "sig": "ET POLICY Large Data Transfer"},
    {"ip": "10.0.0.47", "cls": "Botnet C2", "score": 0.68, "weight": 61,
     "host": "WS-047", "user": "CORP\\erin", "sig": "ET MALWARE Cobalt Strike Beacon"},
    {"ip": "10.0.0.59", "cls": "Port scan", "score": 0.87, "weight": 88,
     "host": "WS-059", "user": "CORP\\dave", "sig": "ET SCAN Masscan Detected"},
    {"ip": "10.0.0.63", "cls": "DoS / DDoS", "score": 0.90, "weight": 70,
     "host": "WS-063", "user": "CORP\\carol", "sig": "ET DOS HTTP Flood"},
]

BENIGN_HOSTS = [
    (f"10.0.0.{i}", f"WS-{i:03d}", u)
    for i, u in zip(
        range(3, 80),
        ["CORP\\alice", "CORP\\bob", "CORP\\carol", "CORP\\erin", "CORP\\svc_backup"] * 16,
    )
]
BENIGN_HOSTS = [h for h in BENIGN_HOSTS if h[0] not in {a["ip"] for a in ATTACKERS}]

SERVICES = [
    ("10.0.0.1", 53, "UDP"), ("10.0.0.1", 443, "TCP"), ("10.0.0.2", 445, "TCP"),
    ("10.0.0.5", 80, "TCP"), ("10.0.0.6", 22, "TCP"), ("8.8.8.8", 53, "UDP"),
]

# Diurnal activity curve (0..1) by hour - quiet nights, busy working day
DIURNAL = [0.25, 0.2, 0.18, 0.18, 0.2, 0.3, 0.5, 0.75, 0.95, 1.0,
           0.95, 0.9, 0.9, 0.95, 1.0, 0.95, 0.85, 0.9, 0.8, 0.7,
           0.6, 0.5, 0.4, 0.3]


class DemoGenerator:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        policy: PolicyEngine,
        broadcast,
        on_alert=None,
    ):
        self.settings = settings
        self.db = db
        self.policy = policy
        self.broadcast = broadcast
        self.on_alert = on_alert
        self._rng = random.Random(20240601)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.alert_ts_offset = 0.0

    # ------------------------------------------------------------ history
    def seed_history(self, hours: int = 48) -> dict:
        """Backfill `hours` of synthetic flows/alerts/incidents/AD events.

        48h so that ?range=24h has a real previous period to compare deltas
        against. All of it is clearly-labelled demo data.
        """
        t0 = time.time()
        now = t0
        start = now - hours * 3600
        rng = self._rng
        days = max(1, hours // 24)
        scale = hours / 24.0

        flow_rows: list[tuple] = []
        alert_rows: list[tuple] = []
        ad_rows: list[tuple] = []
        incident_specs: list[dict] = []

        bucket = 300
        n_buckets = int(hours * 3600 / bucket)
        alert_threshold = self.settings.thresholds.alert

        # spread each attacker's flagged flows over the whole window, denser in
        # the three daily attack windows (so every day looks like the design)
        attacker_schedule: dict[str, list[float]] = {}
        for a in ATTACKERS:
            times = []
            for _ in range(int(a["weight"] * scale)):
                r = rng.random()
                if r < 1.0:
                    win = rng.choice([(14.0, 16.5), (19.5, 21.5), (7.8, 8.6)])
                    h = rng.uniform(*win)
                else:
                    h = rng.uniform(0, 24)
                day = rng.randrange(days)
                times.append(start + day * 86400 + h * 3600 + rng.random() * 3600)
            times = sorted(t for t in times if t <= now)
            attacker_schedule[a["ip"]] = times

        for i in range(n_buckets):
            b_ts = start + i * bucket
            if b_ts > now:
                break
            hour = time.localtime(b_ts).tm_hour
            load = DIURNAL[hour]
            # benign flows
            n_benign = max(4, int(self._rng.gauss(28 * load + 6, 5)))
            for _ in range(n_benign):
                host_ip, host_name, user = BENIGN_HOSTS[rng.randrange(len(BENIGN_HOSTS))]
                dst, dport, proto = SERVICES[rng.randrange(len(SERVICES))]
                if rng.random() < 0.5 and dst != "8.8.8.8":
                    src, sport, dst_ip, dp = dst, dport, host_ip, rng.randint(49152, 65535)
                    ingress = 0
                else:
                    src, sport, dst_ip, dp = host_ip, rng.randint(49152, 65535), dst, dport
                    ingress = 1 if dst.startswith("10.0.0.") else 0
                pkts = rng.randint(3, 60)
                score = round(min(0.58, abs(rng.gauss(0.18, 0.11))), 4)
                size = rng.randint(200, 1500)
                # a few bulk transfers keep the traffic chart at lab-realistic scale
                bulk = rng.random() < 0.05
                nbytes = rng.randint(400_000_000, 2_500_000_000) if bulk else pkts * size
                ts_start = b_ts + rng.random() * bucket
                ts_end = ts_start + rng.uniform(0.05, 4.0)
                flow_rows.append((
                    ts_start, ts_end, ts_end + rng.uniform(0.3, 2.5),
                    src, dst_ip, sport, dp, proto, nbytes, pkts, ingress, score,
                    "BENIGN",
                ))

        # attacker flows
        for a in ATTACKERS:
            for ts in attacker_schedule[a["ip"]]:
                if ts < start or ts > now:
                    continue
                dst, dport, proto = SERVICES[rng.randrange(3, len(SERVICES))]
                if a["cls"] in ("Port scan", "DoS / DDoS"):
                    dst, dport, proto = "10.0.0.20", rng.choice([22, 80, 443, 3389, 445]), "TCP"
                pkts = rng.randint(2, 40)
                nbytes = pkts * rng.randint(60, 900)
                score = round(min(0.99, max(0.3, rng.gauss(a["score"], 0.06))), 4)
                ts_end = ts + rng.uniform(0.01, 2.0)
                flow_rows.append((
                    ts, ts_end, ts_end + rng.uniform(0.3, 2.5),
                    a["ip"], dst, rng.randint(40000, 65000), dport, proto,
                    nbytes, pkts, 0, score, a["cls"],
                ))

        flow_rows.sort(key=lambda r: r[1])
        self.db.bulk_insert(
            """
            INSERT INTO flows (ts_start, ts_end, scored_at, src_ip, dst_ip, src_port,
                               dst_port, proto, bytes, packets, ingress, attack_score,
                               predicted_class)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            flow_rows,
        )

        # ---------------------------------------------- Suricata alerts
        for a in ATTACKERS:
            n = max(8, a["weight"] // 6)
            for _ in range(n):
                ts = attacker_schedule[a["ip"]][rng.randrange(len(attacker_schedule[a["ip"]]))]
                alert_rows.append((
                    ts, a["ip"], "10.0.0.20", rng.randint(40000, 65000),
                    22 if "Brute" in a["cls"] else 80,
                    a["sig"],
                    2 if a["score"] >= 0.8 else 3,
                    "attempted-recon" if "Port" in a["cls"] else "generic",
                ))
        # plus a baseline of routine signature hits
        for _ in range(120):
            h, u, _n = BENIGN_HOSTS[rng.randrange(len(BENIGN_HOSTS))]
            alert_rows.append((
                start + rng.random() * hours * 3600, h, "10.0.0.5", 443, 80,
                "ET POLICY Possible Corporate Policy Violation", 3, "policy",
            ))
        alert_rows.sort(key=lambda r: r[0])
        self.db.bulk_insert(
            """
            INSERT INTO suricata_alerts (ts, src_ip, dst_ip, src_port, dst_port,
                                         signature, severity, category)
            VALUES (?,?,?,?,?,?,?,?)""",
            alert_rows,
        )

        # ---------------------------------------------- incidents + audit
        # status follows the real policy tiers (score >= B isolate, >= A
        # await approval, else log only) - never hardcode the design's counts
        isolate_threshold = self.settings.thresholds.isolate
        for idx, a in enumerate(ATTACKERS):
            ts = now - (2 + idx * 5) * 60 - rng.randint(0, 90)
            if a["score"] >= isolate_threshold:
                status = "isolated"
            elif a["score"] >= alert_threshold:
                status = "awaiting_approval"
            else:
                status = "logged"
            pattern = {"Port scan": "Port scan", "Brute force": "SSH brute force",
                       "DoS / DDoS": "SYN flood (DoS)", "Other": "Unusual DNS volume",
                       "Exfiltration": "Large outbound transfer", "Botnet C2": "Botnet C2 beacon"}[a["cls"]]
            inc_id = self.db.insert_incident({
                "ts": ts, "src_ip": a["ip"], "pattern": pattern,
                "max_score": a["score"], "flow_count": a["weight"],
                "suricata_match": 1 if a["score"] >= 0.7 else 0,
                "status": status,
            })
            if status == "isolated":
                self.db.insert_audit({
                    "ts": ts, "ip": a["ip"], "action": "isolate", "actor": "auto",
                    "score": a["score"], "dry_run": int(self.settings.response.dry_run),
                    "detail": f"{'would isolate' if self.settings.response.dry_run else 'isolated'} "
                              f"{a['ip']} (demo)",
                })
                self.db.set_host_status(a["ip"], "isolated",
                                        now + self.settings.response.isolation_ttl_min * 60)
            elif status == "awaiting_approval":
                self.db.insert_audit({
                    "ts": ts, "ip": a["ip"], "action": "escalate", "actor": "auto",
                    "score": a["score"], "dry_run": 1,
                    "detail": "awaiting analyst approval (medium confidence)",
                })
            incident_specs.append({"ip": a["ip"], "status": status})

        # earlier-in-the-window isolate actions from prior attack waves, so the
        # 48h KPI reflects a real history rather than a hardcoded number
        for j, ip in enumerate(["10.0.0.71", "10.0.0.72", "10.0.0.73"]):
            ts = now - (11 + j * 3) * 3600 - rng.randint(0, 600)
            self.db.insert_audit({
                "ts": ts, "ip": ip, "action": "isolate", "actor": "auto",
                "score": round(rng.uniform(0.86, 0.95), 2),
                "dry_run": int(self.settings.response.dry_run),
                "detail": f"{'would isolate' if self.settings.response.dry_run else 'isolated'} "
                          f"{ip} (demo, prior wave)",
            })
            self.db.set_host_status(ip, "isolated",
                                    now + self.settings.response.isolation_ttl_min * 60)

        # ---------------------------------------------- hosts
        flagged: dict[str, dict] = {}
        for row in flow_rows:
            ip, score, cls = row[3], row[11], row[12]
            meta = flagged.setdefault(ip, {"n": 0, "max": 0.0, "cls": cls})
            if score >= alert_threshold:
                meta["n"] += 1
                meta["max"] = max(meta["max"], score)
        attack_map = {a["ip"]: a for a in ATTACKERS}
        host_pool = {h[0]: h for h in BENIGN_HOSTS}
        for ip, meta in flagged.items():
            a = attack_map.get(ip)
            if a:
                hostname, user = a["host"], a["user"]
            elif ip in host_pool:
                _i, hostname, user = host_pool[ip]
            else:
                hostname, user = None, None
            status_row = self.db.query_one("SELECT status FROM hosts WHERE ip=?", (ip,))
            self.db.upsert_host({
                "ip": ip, "hostname": hostname, "user": user,
                "last_seen": now - rng.randint(0, 600),
                "risk": round(meta["max"], 3), "flagged_flows": meta["n"],
                "status": (status_row or {}).get("status", "active"),
                "isolated_until": None,
            })

        # ---------------------------------------------- AD events (4h shape from the design)
        ad_shape = {0: 120, 4: 60, 8: 640, 12: 820, 16: 710, 20: 260}
        for day in range(days):
            for h in range(0, 24, 4):
                total = ad_shape.get(h, 200)
                base_ts = start + day * 86400 + h * 3600
                if base_ts > now:
                    continue
                for _ in range(total):
                    hh, u, hn = BENIGN_HOSTS[rng.randrange(len(BENIGN_HOSTS))]
                    r = rng.random()
                    if r < 0.01:
                        result, eid = "lockout", 4740
                    elif r < 0.14:
                        result, eid = "failure", 4625
                    else:
                        result, eid = "success", 4624
                    ad_rows.append((
                        base_ts + rng.random() * 4 * 3600, eid,
                        "CORP\\alice" if result != "success" else u, hn, hh, result,
                    ))
        # lockouts / failures from the flagged hosts
        for a in ATTACKERS[:4]:
            for _ in range(rng.randint(3, 9)):
                ad_rows.append((now - rng.random() * 6 * 3600, 4740,
                                a["user"], a["host"], a["ip"], "lockout"))
            for _ in range(rng.randint(10, 30)):
                ad_rows.append((now - rng.random() * 6 * 3600, 4625,
                                a["user"], a["host"], a["ip"], "failure"))
        ad_rows.sort(key=lambda r: r[0])
        self.db.bulk_insert(
            "INSERT INTO ad_events (ts, event_id, account, host, src_ip, result) "
            "VALUES (?,?,?,?,?,?)",
            ad_rows,
        )

        elapsed = time.time() - t0
        stats = {
            "flows": len(flow_rows), "alerts": len(alert_rows),
            "ad_events": len(ad_rows), "seconds": round(elapsed, 2),
        }
        log.info("demo history seeded: %s", stats)
        return stats

    # --------------------------------------------------------------- live
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="demo-live", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        rng = random.Random(99)
        next_alert_at = time.time() + 8
        while not self._stop.is_set():
            self._tick(rng)
            if time.time() >= next_alert_at:
                self._emit_alert(rng)
                next_alert_at = time.time() + rng.uniform(10, 25)
            self._stop.wait(2.0)

    def _tick(self, rng: random.Random) -> None:
        now = time.time()
        made_incident = False
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.22:
                a = ATTACKERS[rng.randrange(len(ATTACKERS))]
                score = round(min(0.99, max(0.3, rng.gauss(a["score"], 0.07))), 4)
                cls, src, dst = a["cls"], a["ip"], "10.0.0.20"
                ingress, dport, proto = 0, rng.choice([22, 80, 443, 3389]), "TCP"
            else:
                host_ip, _hn, _u = BENIGN_HOSTS[rng.randrange(len(BENIGN_HOSTS))]
                dst_svc, dport, proto = SERVICES[rng.randrange(len(SERVICES))]
                score = round(min(0.58, abs(rng.gauss(0.17, 0.1))), 4)
                cls = "BENIGN"
                src, dst = host_ip, dst_svc
                ingress = 1 if dst_svc.startswith("10.0.0.") else 0
            flow = ClosedFlow(
                features={}, src_ip=src, dst_ip=dst,
                src_port=rng.randint(40000, 65000), dst_port=dport, proto=proto,
                start_ts=now - rng.uniform(0.1, 3), end_ts=now,
                bytes=rng.randint(500, 90_000), packets=rng.randint(2, 40),
            )
            det = Detection(attack_score=score, predicted_class=cls,
                            detector="demo", probabilities={})
            incident = self.policy.evaluate(flow, det)
            made_incident = made_incident or incident is not None
            self.broadcast({
                "type": "flow",
                "data": {"src_ip": src, "dst_ip": dst, "attack_score": score,
                         "predicted_class": cls, "ingress": ingress, "ts": now},
            })
            # store the demo flow (history tables stay queryable)
            self.db.insert_flow({
                "ts_start": flow.start_ts, "ts_end": flow.end_ts, "scored_at": now,
                "src_ip": src, "dst_ip": dst, "src_port": flow.src_port,
                "dst_port": dport, "proto": proto, "bytes": flow.bytes,
                "packets": flow.packets, "ingress": ingress,
                "attack_score": score, "predicted_class": cls,
            })
            # network-contact telemetry (demo-labelled): keeps the Network
            # contacts card live without a capture interface
            if rng.random() < 0.5:
                if cls == "BENIGN":
                    dom = rng.choice([
                        "www.example.com", "example.com", "www.github.com",
                        "github.com", "cdn.example.org", "www.wikipedia.org",
                    ])
                    source = "dns" if rng.random() < 0.4 else rng.choice(["sni", "http"])
                else:
                    dom = f"exfil-{rng.randint(1000, 9999)}.beacon.example"
                    source = "dns"
                try:
                    self.db.insert_domain(now, src, dom, source)
                except Exception:
                    log.exception("demo domain insert failed")
        self.broadcast({"type": "kpi", "data": {"ts": now, "incident": made_incident}})

    def _emit_alert(self, rng: random.Random) -> None:
        a = ATTACKERS[rng.randrange(len(ATTACKERS))]
        now = time.time()
        alert = {
            "ts": now, "src_ip": a["ip"], "dst_ip": "10.0.0.20",
            "src_port": rng.randint(40000, 65000), "dst_port": 80,
            "signature": a["sig"], "severity": 2, "category": "attempted-recon",
        }
        alert["id"] = self.db.insert_alert(alert)
        if self.on_alert:
            self.on_alert(alert)
