"""SQLite schema + queries (WAL mode, standard library only)."""
from __future__ import annotations

import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

# Blocklist domain validation: labels of letters/digits/hyphen (no leading or
# trailing hyphen per label), dot-separated, total length max 253.
_BLOCK_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$")


def _valid_domain_shape(d: str) -> bool:
    if not d or len(d) > 253 or ".." in d:
        return False
    return all(_BLOCK_LABEL_RE.match(label) for label in d.split("."))


def normalize_domain(domain: str) -> str:
    """Lowercase, strip a single trailing dot and a leading 'www.' label.

    Raises ValueError on anything that is not a plausible domain name.
    """
    if not isinstance(domain, str):
        raise ValueError(f"domain must be a string, got {type(domain).__name__}")
    d = domain.strip().lower()
    if d.endswith("."):
        d = d[:-1]
    if d.startswith("www."):
        d = d[4:]
    if not _valid_domain_shape(d):
        raise ValueError(f"invalid domain: {domain!r}")
    return d


def domain_matches(blocked: str, query: str) -> bool:
    """True when `query` equals `blocked` or is a subdomain of it."""
    q = (query or "").lower().rstrip(".")
    b = (blocked or "").lower().rstrip(".")
    return q == b or q.endswith("." + b)

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY,
  ts_start REAL NOT NULL,
  ts_end REAL NOT NULL,
  scored_at REAL,
  src_ip TEXT NOT NULL,
  dst_ip TEXT NOT NULL,
  src_port INTEGER,
  dst_port INTEGER,
  proto TEXT,
  bytes INTEGER DEFAULT 0,
  packets INTEGER DEFAULT 0,
  ingress INTEGER DEFAULT 0,
  attack_score REAL,
  predicted_class TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_ts_end ON flows(ts_end);
CREATE INDEX IF NOT EXISTS idx_flows_src ON flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_flows_score ON flows(attack_score);

CREATE TABLE IF NOT EXISTS suricata_alerts (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  src_ip TEXT,
  dst_ip TEXT,
  src_port INTEGER,
  dst_port INTEGER,
  signature TEXT,
  severity INTEGER,
  category TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON suricata_alerts(ts);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  src_ip TEXT NOT NULL,
  pattern TEXT,
  max_score REAL,
  flow_count INTEGER DEFAULT 0,
  suricata_match INTEGER DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'logged',
  related_domains TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(ts);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS actions_audit (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  ip TEXT NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  score REAL,
  dry_run INTEGER NOT NULL DEFAULT 1,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON actions_audit(ts);

CREATE TABLE IF NOT EXISTS ad_events (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  event_id INTEGER,
  account TEXT,
  host TEXT,
  src_ip TEXT,
  result TEXT
);
CREATE INDEX IF NOT EXISTS idx_ad_ts ON ad_events(ts);

CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY,
  hostname TEXT,
  mac TEXT,
  user TEXT,
  last_seen REAL,
  risk REAL DEFAULT 0,
  flagged_flows INTEGER DEFAULT 0,
  status TEXT DEFAULT 'active',
  isolated_until REAL
);

CREATE TABLE IF NOT EXISTS flow_alert_links (
  flow_id INTEGER NOT NULL,
  alert_id INTEGER NOT NULL,
  PRIMARY KEY (flow_id, alert_id)
);

CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  src_ip TEXT NOT NULL,
  domain TEXT NOT NULL,
  source TEXT,
  category TEXT
);
CREATE INDEX IF NOT EXISTS idx_domains_ts ON domains(ts);
CREATE INDEX IF NOT EXISTS idx_domains_src ON domains(src_ip);

-- Browser telemetry is deliberately separate from packet-derived domains.
CREATE TABLE IF NOT EXISTS browser_activity (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  browser TEXT NOT NULL,
  tab_ref TEXT NOT NULL,
  top_level_domain TEXT NOT NULL,
  active INTEGER NOT NULL,
  window_focused INTEGER NOT NULL,
  document_visible INTEGER NOT NULL,
  media_state TEXT NOT NULL DEFAULT 'unavailable',
  provider_domain TEXT,
  embedded INTEGER NOT NULL DEFAULT 0,
  playback_seconds REAL NOT NULL DEFAULT 0,
  active_seconds REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_browser_activity_ts ON browser_activity(ts);
CREATE INDEX IF NOT EXISTS idx_browser_activity_domain ON browser_activity(top_level_domain, ts);

-- Analyst-maintained domain blocklist. scope is 'all' or one client IP.
-- Matching includes subdomains (blocking example.com also blocks a.example.com).
CREATE TABLE IF NOT EXISTS blocklist (
  domain TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'all',
  added_by TEXT,
  ts REAL,
  reason TEXT,
  PRIMARY KEY (domain, scope)
);
CREATE INDEX IF NOT EXISTS idx_blocklist_scope ON blocklist(scope);
"""

INSERT_FLOW = """
INSERT INTO flows (ts_start, ts_end, scored_at, src_ip, dst_ip, src_port, dst_port,
                   proto, bytes, packets, ingress, attack_score, predicted_class)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
"""
INSERT_ALERT = """
INSERT INTO suricata_alerts (ts, src_ip, dst_ip, src_port, dst_port, signature, severity, category)
VALUES (?,?,?,?,?,?,?,?)
"""
INSERT_INCIDENT = """
INSERT INTO incidents (ts, src_ip, pattern, max_score, flow_count, suricata_match, status)
VALUES (?,?,?,?,?,?,?)
"""
INSERT_AUDIT = """
INSERT INTO actions_audit (ts, ip, action, actor, score, dry_run, detail)
VALUES (?,?,?,?,?,?,?)
"""
INSERT_AD = """
INSERT INTO ad_events (ts, event_id, account, host, src_ip, result) VALUES (?,?,?,?,?,?)
"""


class Database:
    def __init__(self, path: str | Path, retention_days: int = 30,
                 alert_threshold: float = 0.60):
        self.path = Path(path)
        self.retention_days = retention_days
        self._alert_threshold = alert_threshold
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        # One shared connection for everything: opening/closing a connection per
        # statement forces a WAL checkpoint on every close (very slow on disk).
        self._conn = self._open_connection()
        self._wal_ready = True
        if not self._integrity_ok():
            # The on-disk image is corrupt (e.g. after a crash / partial write).
            # Preserve the broken files for forensics, then start fresh so the
            # app keeps running instead of 500-ing on every query.
            self._quarantine_corrupt()
            self._conn = self._open_connection()
        self.init_schema()

    # ------------------------------------------------------------ connection
    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15.0,
                               check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _integrity_ok(self) -> bool:
        try:
            row = self._conn.execute("PRAGMA integrity_check").fetchone()
            return bool(row) and row[0] == "ok"
        except sqlite3.Error:
            return False

    def _quarantine_corrupt(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass
        stamp = int(time.time())
        for suffix in ("", "-wal", "-shm"):
            pp = Path(str(self.path) + suffix)
            if pp.exists():
                dest = self.path.parent / f"{self.path.name}{suffix}.corrupt.{stamp}"
                try:
                    pp.replace(dest)
                except OSError:
                    try:
                        pp.unlink()
                    except OSError:
                        pass

    def connect(self) -> sqlite3.Connection:
        """The shared connection. Callers must hold `self._lock`."""
        return self._conn

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self._conn.close()

    def init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """Additive migrations for databases created before a column existed.
        (SQLite has no IF NOT EXISTS for ADD COLUMN - check the index first.)"""
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(hosts)")}
        if "mac" not in cols:
            self._conn.execute("ALTER TABLE hosts ADD COLUMN mac TEXT")
        dcols = {r[1] for r in self._conn.execute("PRAGMA table_info(domains)")}
        if "category" not in dcols:
            self._conn.execute("ALTER TABLE domains ADD COLUMN category TEXT")
        bcols = {r[1] for r in self._conn.execute("PRAGMA table_info(browser_activity)")}
        if "active_seconds" not in bcols:
            self._conn.execute("ALTER TABLE browser_activity ADD COLUMN active_seconds REAL NOT NULL DEFAULT 0")
        icols = {r[1] for r in self._conn.execute("PRAGMA table_info(incidents)")}
        if "related_domains" not in icols:
            self._conn.execute("ALTER TABLE incidents ADD COLUMN related_domains TEXT")

    def ping(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    # --------------------------------------------------------------- writes
    def _exec(self, sql: str, params: Iterable[Any]) -> int:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def insert_flow(self, f: dict[str, Any]) -> int:
        return self._exec(
            INSERT_FLOW,
            (
                f["ts_start"], f["ts_end"], f.get("scored_at") or time.time(),
                f["src_ip"], f["dst_ip"], f.get("src_port"), f.get("dst_port"),
                f.get("proto"), int(f.get("bytes") or 0), int(f.get("packets") or 0),
                1 if f.get("ingress") else 0, f.get("attack_score"), f.get("predicted_class"),
            ),
        )

    def insert_alert(self, a: dict[str, Any]) -> int:
        return self._exec(
            INSERT_ALERT,
            (
                a["ts"], a.get("src_ip"), a.get("dst_ip"), a.get("src_port"),
                a.get("dst_port"), a.get("signature"), a.get("severity"), a.get("category"),
            ),
        )

    def insert_incident(self, i: dict[str, Any]) -> int:
        return self._exec(
            INSERT_INCIDENT,
            (
                i["ts"], i["src_ip"], i.get("pattern"), i.get("max_score"),
                int(i.get("flow_count") or 0), 1 if i.get("suricata_match") else 0,
                i.get("status", "logged"),
            ),
        )

    def insert_audit(self, a: dict[str, Any]) -> int:
        return self._exec(
            INSERT_AUDIT,
            (
                a["ts"], a["ip"], a["action"], a["actor"], a.get("score"),
                1 if a.get("dry_run") else 0, a.get("detail"),
            ),
        )

    def insert_ad_event(self, e: dict[str, Any]) -> int:
        return self._exec(
            INSERT_AD,
            (
                e["ts"], e.get("event_id"), e.get("account"), e.get("host"),
                e.get("src_ip"), e.get("result"),
            ),
        )

    def link_flow_alert(self, flow_id: int, alert_id: int) -> None:
        self._exec(
            "INSERT OR IGNORE INTO flow_alert_links (flow_id, alert_id) VALUES (?,?)",
            (flow_id, alert_id),
        )

    def bulk_insert(self, sql: str, rows: list[tuple]) -> None:
        if not rows:
            return
        with self._lock:
            self._conn.executemany(sql, rows)
            self._conn.commit()

    def set_incident_status(self, incident_id: int, status: str) -> None:
        self._exec("UPDATE incidents SET status=? WHERE id=?", (status, incident_id))

    def set_related_domains(self, incident_id: int, domains: list[str]) -> None:
        """Store the distinct network-contact domains of the offending source
        as a JSON list. Purely informational - nothing is auto-blocked."""
        import json

        uniq = sorted({d for d in domains if d})
        self._exec("UPDATE incidents SET related_domains=? WHERE id=?",
                   (json.dumps(uniq), incident_id))

    def related_domains_for(self, src_ip: str, window_s: float,
                            now: float) -> list[str]:
        """Distinct domains the source produced inside the policy window."""
        rows = self.query(
            "SELECT DISTINCT domain FROM domains WHERE src_ip=? AND ts>=? AND ts<?",
            (src_ip, now - window_s, now),
        )
        return [r["domain"] for r in rows]

    def mark_suricata_match(self, incident_id: int) -> None:
        self._exec("UPDATE incidents SET suricata_match=1 WHERE id=?", (incident_id,))

    def update_incident_stats(self, incident_id: int, score: float) -> None:
        """Extend an open incident instead of spamming a new row per flow."""
        self._exec(
            "UPDATE incidents SET max_score=MAX(max_score,?), flow_count=flow_count+1 "
            "WHERE id=?",
            (score, incident_id),
        )

    def upsert_host(self, h: dict[str, Any]) -> None:
        self._exec(
            """
            INSERT INTO hosts (ip, hostname, mac, user, last_seen, risk, flagged_flows, status, isolated_until)
            VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(ip) DO UPDATE SET
              hostname=COALESCE(excluded.hostname, hosts.hostname),
              mac=COALESCE(excluded.mac, hosts.mac),
              user=COALESCE(excluded.user, hosts.user),
              last_seen=MAX(COALESCE(excluded.last_seen,0), COALESCE(hosts.last_seen,0)),
              risk=excluded.risk,
              flagged_flows=excluded.flagged_flows,
              status=excluded.status,
              isolated_until=excluded.isolated_until
            """,
            (
                h["ip"], h.get("hostname"), h.get("mac"), h.get("user"), h.get("last_seen"),
                float(h.get("risk") or 0), int(h.get("flagged_flows") or 0),
                h.get("status", "active"), h.get("isolated_until"),
            ),
        )

    def update_host_mac(self, ip: str, mac: str) -> None:
        """Set the source MAC once it is observed (never overwrite with NULL)."""
        self._exec(
            "UPDATE hosts SET mac=? WHERE ip=? AND (mac IS NULL OR mac='')",
            (mac, ip),
        )

    def set_host_status(self, ip: str, status: str, isolated_until: float | None = None) -> None:
        self._exec(
            "UPDATE hosts SET status=?, isolated_until=? WHERE ip=?",
            (status, isolated_until, ip),
        )

    # --------------------------------------------------------------- reads
    @staticmethod
    def _rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[dict]:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return self._rows(self._conn, sql, params)

    def query_one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: tuple = (), default: Any = 0) -> Any:
        row = self.query_one(sql, params)
        if not row:
            return default
        val = next(iter(row.values()))
        return default if val is None else val

    # ---- KPI summary (definition from the brief, section 11) -------------
    def summary(self, start: float, end: float, prev_start: float) -> dict[str, Any]:
        def block(s: float, e: float) -> dict[str, Any]:
            flows = self.scalar(
                "SELECT COUNT(*) FROM flows WHERE ts_end>=? AND ts_end<?", (s, e)
            )
            anomalies = self.scalar(
                "SELECT COUNT(*) FROM flows WHERE ts_end>=? AND ts_end<? AND attack_score>=?",
                (s, e, self._alert_threshold),
            )
            isolated = self.scalar(
                "SELECT COUNT(DISTINCT ip) FROM actions_audit "
                "WHERE action='isolate' AND ts>=? AND ts<?",
                (s, e),
            )
            suricata = self.scalar(
                "SELECT COUNT(*) FROM suricata_alerts WHERE ts>=? AND ts<?", (s, e)
            )
            det = self.scalar(
                "SELECT AVG(scored_at - ts_end) FROM flows "
                "WHERE ts_end>=? AND ts_end<? AND scored_at IS NOT NULL",
                (s, e),
                default=None,
            )
            return {
                "flows": flows,
                "anomalies": anomalies,
                "isolated": isolated,
                "suricata": suricata,
                "detection_time": round(det, 3) if det is not None else None,
            }

        cur = block(start, end)
        prev = block(prev_start, start)
        awaiting = self.scalar(
            "SELECT COUNT(*) FROM incidents WHERE status='awaiting_approval' AND ts>=? AND ts<?",
            (start, end),
        )

        def delta(key: str) -> float | None:
            p, c = prev[key], cur[key]
            if p is None or c is None:
                return None
            if isinstance(p, float) or isinstance(c, float):
                return round(float(c) - float(p), 3)
            if p == 0:
                # no prior baseline: a percentage delta is undefined
                return None
            return round((c - p) / p * 100.0, 1)

        return {
            "flows_scored": {"value": cur["flows"], "delta_pct": delta("flows")},
            "anomalies": {"value": cur["anomalies"], "delta_pct": delta("anomalies")},
            "hosts_isolated": {
                "value": cur["isolated"],
                "awaiting_approval": awaiting,
                "delta_abs": (cur["isolated"] - prev["isolated"]) if prev["isolated"] is not None else None,
            },
            "suricata_alerts": {"value": cur["suricata"], "delta_pct": delta("suricata")},
            "avg_detection_time": {
                "value": cur["detection_time"],
                "delta_abs": (
                    round(cur["detection_time"] - prev["detection_time"], 3)
                    if cur["detection_time"] is not None and prev["detection_time"] is not None
                    else None
                ),
            },
        }

    # ---- chart series ----------------------------------------------------
    def anomaly_series(self, start: float, end: float, bucket: int = 300) -> list[dict]:
        return self.query(
            """
            SELECT CAST(ts_end/? AS INTEGER)*? AS b,
                   MAX(attack_score) AS max,
                   AVG(attack_score) AS avg
            FROM flows WHERE ts_end>=? AND ts_end<? AND attack_score IS NOT NULL
            GROUP BY b ORDER BY b
            """,
            (bucket, bucket, start, end),
        )

    def attack_types(self, start: float, end: float, benign: str) -> list[dict]:
        return self.query(
            """
            SELECT predicted_class AS label, COUNT(*) AS count
            FROM flows
            WHERE ts_end>=? AND ts_end<? AND attack_score>=? AND predicted_class IS NOT NULL
              AND predicted_class != ?
            GROUP BY predicted_class ORDER BY count DESC
            """,
            (start, end, self._alert_threshold, benign),
        )

    def traffic(self, start: float, end: float, bucket: int = 3600) -> list[dict]:
        """Inbound = destination inside the monitored subnet (ingress flag set by pipeline)."""
        return self.query(
            """
            SELECT CAST(ts_end/? AS INTEGER)*? AS b,
                   SUM(CASE WHEN ingress=1 THEN bytes ELSE 0 END)*8/? AS inbound_bps,
                   SUM(CASE WHEN ingress=0 THEN bytes ELSE 0 END)*8/? AS outbound_bps
            FROM flows WHERE ts_end>=? AND ts_end<? GROUP BY b ORDER BY b
            """,
            (bucket, bucket, bucket, bucket, start, end),
        )

    def top_sources(self, start: float, end: float, limit: int = 8) -> list[dict]:
        return self.query(
            """
            SELECT src_ip AS ip, COUNT(*) AS count
            FROM flows
            WHERE ts_end>=? AND ts_end<? AND attack_score>=?
            GROUP BY src_ip ORDER BY count DESC LIMIT ?
            """,
            (start, end, self._alert_threshold, limit),
        )

    def top_talkers(self, start: float, end: float, limit: int = 10) -> list[dict]:
        """Hosts inside the monitored subnet ranked by transferred bytes."""
        rows = self.query(
            """
            SELECT CASE WHEN ingress=1 THEN dst_ip ELSE src_ip END AS ip,
                   SUM(CASE WHEN ingress=1 THEN bytes ELSE 0 END) AS inb,
                   SUM(CASE WHEN ingress=0 THEN bytes ELSE 0 END) AS outb,
                   COUNT(*) AS flows
            FROM flows WHERE ts_end>=? AND ts_end<?
            GROUP BY ip ORDER BY (inb+outb) DESC LIMIT ?
            """,
            (start, end, limit),
        )
        return [
            {
                "ip": r["ip"],
                "inbound_mb": round((r["inb"] or 0) / 1e6, 2),
                "outbound_mb": round((r["outb"] or 0) / 1e6, 2),
                "flows": r["flows"],
            }
            for r in rows
        ]

    def protocol_split(self, start: float, end: float) -> list[dict]:
        return self.query(
            """
            SELECT proto AS label, SUM(bytes) AS count
            FROM flows WHERE ts_end>=? AND ts_end<?
            GROUP BY proto ORDER BY count DESC
            """,
            (start, end),
        )

    def alerts_by_hour(self, start: float, end: float) -> list[dict]:
        ml = {
            r["b"]: r["c"]
            for r in self.query(
                "SELECT CAST(ts_end/3600 AS INTEGER)*3600 AS b, COUNT(*) AS c "
                "FROM flows WHERE ts_end>=? AND ts_end<? AND attack_score>=? GROUP BY b",
                (start, end, self._alert_threshold),
            )
        }
        su = {
            r["b"]: r["c"]
            for r in self.query(
                "SELECT CAST(ts/3600 AS INTEGER)*3600 AS b, COUNT(*) AS c "
                "FROM suricata_alerts WHERE ts>=? AND ts<? GROUP BY b",
                (start, end),
            )
        }
        buckets = sorted(set(ml) | set(su))
        return [{"b": b, "ml": ml.get(b, 0), "suricata": su.get(b, 0)} for b in buckets]

    def incidents(self, start: float, end: float, limit: int = 50) -> list[dict]:
        rows = self.query(
            "SELECT * FROM incidents WHERE ts>=? AND ts<? ORDER BY ts DESC LIMIT ?",
            (start, end, limit),
        )
        import json

        for r in rows:
            raw = r.get("related_domains")
            if raw:
                try:
                    r["related_domains"] = json.loads(raw)
                except (ValueError, TypeError):
                    r["related_domains"] = []
            else:
                r["related_domains"] = []
        return rows

    def incident_by_id(self, incident_id: int) -> dict | None:
        import json

        row = self.query_one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if row is not None:
            raw = row.get("related_domains")
            if raw:
                try:
                    row["related_domains"] = json.loads(raw)
                except (ValueError, TypeError):
                    row["related_domains"] = []
            else:
                row["related_domains"] = []
        return row

    def users(self, start: float, end: float) -> list[dict]:
        return self.query(
            """
            SELECT ip, hostname, mac, user, risk, flagged_flows, status, last_seen
            FROM hosts
            WHERE last_seen IS NOT NULL AND last_seen>=? AND last_seen<?
            ORDER BY risk DESC, flagged_flows DESC
            """,
            (start, end),
        )

    def ad_activity(self, start: float, end: float, bucket: int = 3600) -> list[dict]:
        return self.query(
            """
            SELECT CAST(ts/? AS INTEGER)*? AS b,
                   SUM(CASE WHEN result='success' THEN 1 ELSE 0 END) AS success,
                   SUM(CASE WHEN result='failure' THEN 1 ELSE 0 END) AS failure,
                   SUM(CASE WHEN result='lockout' THEN 1 ELSE 0 END) AS lockout
            FROM ad_events WHERE ts>=? AND ts<? GROUP BY b ORDER BY b
            """,
            (bucket, bucket, start, end),
        )

    def failed_logons(self, start: float, end: float, limit: int = 50) -> list[dict]:
        return self.query(
            "SELECT * FROM ad_events WHERE result='failure' AND ts>=? AND ts<? "
            "ORDER BY ts DESC LIMIT ?",
            (start, end, limit),
        )

    def report_summary(self, start: float, end: float) -> dict[str, Any]:
        attacks = self.query(
            """
            SELECT predicted_class AS label, COUNT(*) AS count,
                   MAX(attack_score) AS max_score, AVG(attack_score) AS avg_score
            FROM flows WHERE ts_end>=? AND ts_end<? AND attack_score>=? AND predicted_class IS NOT NULL
            GROUP BY predicted_class ORDER BY count DESC
            """,
            (start, end, self._alert_threshold),
        )
        return {
            "flows_scored": self.scalar(
                "SELECT COUNT(*) FROM flows WHERE ts_end>=? AND ts_end<?", (start, end)
            ),
            "anomalies": self.scalar(
                "SELECT COUNT(*) FROM flows WHERE ts_end>=? AND ts_end<? AND attack_score>=?",
                (start, end, self._alert_threshold),
            ),
            "suricata_alerts": self.scalar(
                "SELECT COUNT(*) FROM suricata_alerts WHERE ts>=? AND ts<?", (start, end)
            ),
            "incidents": self.scalar(
                "SELECT COUNT(*) FROM incidents WHERE ts>=? AND ts<?", (start, end)
            ),
            "isolated_actions": self.scalar(
                "SELECT COUNT(*) FROM actions_audit WHERE action='isolate' AND ts>=? AND ts<?",
                (start, end),
            ),
            "attack_breakdown": attacks,
            "top_sources": self.top_sources(start, end, limit=10),
        }

    def export_flows(self, start: float, end: float, limit: int = 100000) -> list[dict]:
        return self.query(
            """
            SELECT datetime(ts_end,'unixepoch') AS time, src_ip, dst_ip, src_port, dst_port,
                   proto, bytes, packets, attack_score, predicted_class
            FROM flows WHERE ts_end>=? AND ts_end<? ORDER BY ts_end DESC LIMIT ?
            """,
            (start, end, limit),
        )

    def export_incidents(self, start: float, end: float) -> list[dict]:
        return self.query(
            """
            SELECT datetime(ts,'unixepoch') AS time, src_ip, pattern, max_score,
                   flow_count, suricata_match, status
            FROM incidents WHERE ts>=? AND ts<? ORDER BY ts DESC
            """,
            (start, end),
        )

    def recent_alerts(self, since: float) -> list[dict]:
        return self.query(
            "SELECT * FROM suricata_alerts WHERE ts>=? ORDER BY ts", (since,)
        )

    def insert_domain(self, ts: float, src_ip: str, domain: str, source: str,
                      category: str = "site") -> int:
        return self._exec(
            "INSERT INTO domains (ts, src_ip, domain, source, category) "
            "VALUES (?,?,?,?,?)",
            (ts, src_ip, domain, source, category),
        )

    def top_domains(self, start: float, end: float, limit: int = 25) -> list[dict]:
        return self.query(
            """
            SELECT domain, source, COUNT(*) AS count,
                   GROUP_CONCAT(DISTINCT src_ip) AS clients,
                   MAX(ts) AS last_seen,
                   MAX(category) AS category
            FROM domains WHERE ts>=? AND ts<?
            GROUP BY domain, source ORDER BY MAX(ts) DESC, count DESC LIMIT ?
            """,
            (start, end, limit),
        )

    def domains_for_host(self, start: float, end: float, ip: str,
                         limit: int = 50) -> list[dict]:
        return self.query(
            """
            SELECT domain, source, COUNT(*) AS count, MAX(ts) AS last_seen,
                   MAX(category) AS category
            FROM domains WHERE ts>=? AND ts<? AND src_ip=?
            GROUP BY domain, source ORDER BY count DESC LIMIT ?
            """,
            (start, end, ip, limit),
        )

    def insert_browser_activity(self, event: dict[str, Any]) -> int:
        return self._exec(
            """INSERT INTO browser_activity
               (ts,browser,tab_ref,top_level_domain,active,window_focused,document_visible,
                media_state,provider_domain,embedded,playback_seconds,active_seconds)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event["ts"], event["browser"], event["tab_ref"], event["top_level_domain"],
             int(event["active"]), int(event["window_focused"]), int(event["document_visible"]),
             event["media_state"], event.get("provider_domain"), int(event["embedded"]),
             float(event["playback_seconds"]), float(event["active_seconds"])),
        )

    # ---- blocklist -------------------------------------------------------
    def add_block(self, domain: str, scope: str = "all",
                  added_by: str | None = None, reason: str | None = None) -> dict:
        """Insert (or refresh) a blocklist entry. Raises ValueError on a bad
        domain or a scope that is not 'all' / a valid IP."""
        d = normalize_domain(domain)
        scope = (scope or "all").strip() or "all"
        if scope != "all":
            import ipaddress

            try:
                scope = str(ipaddress.ip_address(scope))
            except ValueError as e:
                raise ValueError(f"invalid scope {scope!r}: must be 'all' or an IP") from e
        with self._lock:
            self._conn.execute(
                """INSERT INTO blocklist (domain, scope, added_by, ts, reason)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(domain, scope) DO UPDATE SET
                     added_by=excluded.added_by, ts=excluded.ts,
                     reason=excluded.reason""",
                (d, scope, added_by, time.time(), reason),
            )
            self._conn.commit()
        return {"domain": d, "scope": scope, "added_by": added_by,
                "reason": reason}

    def remove_block(self, domain: str, scope: str = "all") -> bool:
        """Delete one entry; True when a row was actually removed."""
        d = normalize_domain(domain)
        scope = (scope or "all").strip() or "all"
        if scope != "all":
            import ipaddress

            try:
                scope = str(ipaddress.ip_address(scope))
            except ValueError as e:
                raise ValueError(f"invalid scope {scope!r}: must be 'all' or an IP") from e
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM blocklist WHERE domain=? AND scope=?", (d, scope)
            )
            self._conn.commit()
            return (cur.rowcount or 0) > 0

    def list_blocks(self) -> list[dict]:
        return self.query(
            "SELECT domain, scope, added_by, ts, reason FROM blocklist "
            "ORDER BY ts DESC"
        )

    def is_blocked(self, domain: str, src_ip: str | None = None) -> bool:
        """True when `domain` matches any blocklist entry whose scope is 'all'
        or equals `src_ip`. Matching includes subdomains."""
        try:
            q = normalize_domain(domain)
        except ValueError:
            return False
        rows = self.query("SELECT domain, scope FROM blocklist")
        for r in rows:
            if r["scope"] != "all" and r["scope"] != src_ip:
                continue
            if domain_matches(r["domain"], q):
                return True
        return False

    def verified_site_sessions(self, start: float, end: float, limit: int = 100) -> list[dict]:
        """Aggregate browser-verified active visits only; never consult domains table."""
        return self.query(
            """SELECT top_level_domain AS domain, MIN(ts) AS first_seen, MAX(ts) AS last_seen,
                      SUM(active_seconds) AS active_seconds,
                      MAX(CASE WHEN active=1 AND window_focused=1 AND document_visible=1
                                    AND media_state IN ('playing','paused','none')
                               AND playback_seconds>=10 THEN playback_seconds ELSE 0 END) AS playback_seconds,
                      MAX(CASE WHEN active=1 AND window_focused=1 AND document_visible=1
                                    AND playback_seconds>=10 AND media_state='playing'
                               THEN provider_domain END) AS provider_domain,
                      MAX(browser) AS browser
               FROM browser_activity
               WHERE ts>=? AND ts<? AND active=1 AND window_focused=1 AND document_visible=1
               GROUP BY top_level_domain ORDER BY last_seen DESC LIMIT ?""",
            (start, end, limit),
        )

    # ---- lifecycle -------------------------------------------------------
    def purge_test_artifacts(self, prefix: str) -> dict[str, int]:
        """Delete every row owned by test IPs (simulation cleanup).

        prefix is like '192.0.2.' (TEST-NET-1) - never a real host prefix.
        """
        with self._lock:
            out: dict[str, int] = {}
            rows = self._conn.execute(
                "SELECT id FROM flows WHERE src_ip LIKE ?", (prefix + "%",)
            ).fetchall()
            flow_ids = [r[0] for r in rows]
            if flow_ids:
                marks = ",".join("?" * len(flow_ids))
                self._conn.execute(
                    f"DELETE FROM flow_alert_links WHERE flow_id IN ({marks})",
                    flow_ids,
                )
            for table, col in (("flows", "src_ip"),
                               ("suricata_alerts", "src_ip"),
                               ("incidents", "src_ip"),
                               ("actions_audit", "ip"),
                               ("domains", "src_ip"),
                               ("hosts", "ip")):
                cur = self._conn.execute(
                    f"DELETE FROM {table} WHERE {col} LIKE ?", (prefix + "%",)
                )
                out[table] = max(cur.rowcount or 0, 0)
            self._conn.commit()
            return out

    def purge_old(self, now: float | None = None) -> int:
        cutoff = (now or time.time()) - self.retention_days * 86400
        with self._lock:
            total = 0
            for table, col in (
                ("flows", "ts_end"),
                ("suricata_alerts", "ts"),
                ("incidents", "ts"),
                ("actions_audit", "ts"),
                ("ad_events", "ts"),
                ("domains", "ts"),
                ("browser_activity", "ts"),
            ):
                cur = self._conn.execute(f"DELETE FROM {table} WHERE {col}<?", (cutoff,))
                total += cur.rowcount
            self._conn.commit()
            return total

    def counts(self) -> dict[str, int]:
        out = {}
        for t in ("flows", "suricata_alerts", "incidents", "actions_audit",
                  "ad_events", "hosts", "domains"):
            out[t] = self.scalar(f"SELECT COUNT(*) FROM {t}")
        return out
