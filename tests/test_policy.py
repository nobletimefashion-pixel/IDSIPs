"""Policy tiers: log / awaiting-approval / auto-isolate, window, whitelist."""
from __future__ import annotations

import time

import pytest

from backend.detector.base import Detection
from backend.policy import PolicyEngine
from backend.sensors.flow_aggregator import ClosedFlow


def flow(src: str, ts: float, dst: str = "93.184.216.34") -> ClosedFlow:
    return ClosedFlow(features={}, src_ip=src, dst_ip=dst, src_port=40000,
                      dst_port=443, proto="TCP", start_ts=ts, end_ts=ts,
                      bytes=100, packets=1)


def det(score: float) -> Detection:
    return Detection(attack_score=score, predicted_class="Port scan",
                     detector="test")


def audit_rows(db, action: str | None = None) -> list[dict]:
    q = "SELECT * FROM actions_audit"
    args: tuple = ()
    if action:
        q += " WHERE action=?"
        args = (action,)
    return db.query(q + " ORDER BY id", args)


# --------------------------------------------------------------------- tiers
def test_tier_boundaries(policy: PolicyEngine):
    t = policy.settings.thresholds
    assert policy.tier(t.alert - 0.01) == "low"
    assert policy.tier(t.alert) == "medium"
    assert policy.tier(t.isolate - 0.001) == "medium"
    assert policy.tier(t.isolate) == "high"
    assert policy.tier(1.0) == "high"


def test_low_score_takes_no_action(policy: PolicyEngine, db):
    for i in range(5):
        assert policy.evaluate(flow("10.0.0.50", time.time() + i), det(0.3)) is None
    assert db.scalar("SELECT COUNT(*) FROM incidents") == 0
    assert audit_rows(db) == []


def test_requires_min_flagged_flows_in_window(policy: PolicyEngine, db):
    now = time.time()
    min_n = policy.settings.policy.min_flagged_flows
    for i in range(min_n - 1):
        assert policy.evaluate(flow("10.0.0.51", now + i), det(0.7)) is None
    assert db.scalar("SELECT COUNT(*) FROM incidents") == 0

    inc = policy.evaluate(flow("10.0.0.51", now + min_n), det(0.7))
    assert inc is not None and inc["status"] == "awaiting_approval"
    assert inc["flow_count"] >= min_n


def test_flows_outside_window_do_not_accumulate(policy: PolicyEngine, db):
    now = time.time()
    span = policy.settings.policy.window_s + 5
    for i in range(3):
        # spaced beyond the window: each is the only flagged flow "in window"
        assert policy.evaluate(flow("10.0.0.52", now + i * span), det(0.7)) is None
    assert db.scalar("SELECT COUNT(*) FROM incidents") == 0


def test_medium_tier_escalates_for_analyst(policy: PolicyEngine, db):
    now = time.time()
    a = policy.settings.thresholds.alert
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow("10.0.0.53", now + i), det(a + 0.05))
    assert inc["status"] == "awaiting_approval"
    rows = audit_rows(db, "escalate")
    assert len(rows) == 1 and rows[0]["actor"] == "auto"


def test_high_tier_auto_isolates_in_dry_run(policy: PolicyEngine, db):
    now = time.time()
    b = policy.settings.thresholds.isolate
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow("10.0.0.54", now + i), det(b + 0.05))
    assert inc["status"] == "isolated"

    rows = audit_rows(db, "isolate")
    assert len(rows) == 1
    assert rows[0]["dry_run"] == 1                    # dry-run is recorded
    assert "noop" in rows[0]["detail"] or "isolate" in rows[0]["detail"]
    host = db.query_one("SELECT status FROM hosts WHERE ip=?", ("10.0.0.54",))
    assert host["status"] == "isolated"


def test_whitelisted_ip_is_never_isolated(policy: PolicyEngine, db):
    now = time.time()
    wl = policy.settings.response.whitelist[0]
    b = policy.settings.thresholds.isolate
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow(wl, now + i), det(b + 0.05))
    assert inc["status"] == "logged"
    assert audit_rows(db, "skip_whitelist")
    assert audit_rows(db, "isolate") == []
    host = db.query_one("SELECT status FROM hosts WHERE ip=?", (wl,))
    assert host is None or host["status"] != "isolated"


# ----------------------------------------------------------- analyst actions
def _medium_incident(policy: PolicyEngine, db, ip: str = "10.0.0.55") -> dict:
    now = time.time()
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow(ip, now + i), det(0.7))
    assert inc and inc["status"] == "awaiting_approval"
    return inc


def test_approve_isolates_and_writes_audit(policy: PolicyEngine, db):
    inc = _medium_incident(policy, db)
    ok, detail = policy.approve(inc["id"], "alice")
    assert ok
    assert db.incident_by_id(inc["id"])["status"] == "isolated"
    rows = [r for r in audit_rows(db, "isolate") if r["actor"] == "analyst:alice"]
    assert rows


def test_deny_marks_denied(policy: PolicyEngine, db):
    inc = _medium_incident(policy, db, "10.0.0.56")
    ok, _ = policy.deny(inc["id"], "bob")
    assert ok
    assert db.incident_by_id(inc["id"])["status"] == "denied"
    assert audit_rows(db, "deny")


def test_cannot_approve_twice(policy: PolicyEngine, db):
    inc = _medium_incident(policy, db, "10.0.0.57")
    ok1, _ = policy.approve(inc["id"], "alice")
    ok2, detail2 = policy.approve(inc["id"], "alice")
    assert ok1 is True and ok2 is False
    assert "not awaiting" in detail2


def test_release_host_clears_isolation(policy: PolicyEngine, db):
    now = time.time()
    b = policy.settings.thresholds.isolate
    for i in range(policy.settings.policy.min_flagged_flows):
        policy.evaluate(flow("10.0.0.58", now + i), det(b + 0.05))
    assert db.query_one(
        "SELECT status FROM hosts WHERE ip=?", ("10.0.0.58",))["status"] == "isolated"

    ok, _ = policy.release_host("10.0.0.58", actor="analyst:carol")
    assert ok
    assert db.query_one(
        "SELECT status FROM hosts WHERE ip=?", ("10.0.0.58",))["status"] == "active"
    assert db.query_one(
        "SELECT status FROM incidents WHERE src_ip=?", ("10.0.0.58",))["status"] == "released"
    assert audit_rows(db, "release")


def test_ttl_expiry_releases(policy: PolicyEngine, db):
    now = time.time()
    b = policy.settings.thresholds.isolate
    for i in range(policy.settings.policy.min_flagged_flows):
        policy.evaluate(flow("10.0.0.59", now + i), det(b + 0.05))
    # push isolated_until into the past, then run the expiry sweep
    db.set_host_status("10.0.0.59", "isolated", now - 1)
    released = policy.expire_isolations(now=now)
    assert released >= 1
    assert db.query_one(
        "SELECT status FROM hosts WHERE ip=?", ("10.0.0.59",))["status"] == "active"


# ------------------------------------------------- related_domains on incidents
def test_incident_records_related_domains(policy: PolicyEngine, db):
    now = time.time()
    db.insert_domain(now - 10, "10.0.0.70", "evil.example.com", "dns")
    db.insert_domain(now - 5, "10.0.0.70", "cdn.evil.example.com", "sni")
    db.insert_domain(now - 5, "10.0.0.99", "other.example.org", "dns")  # other host
    a = policy.settings.thresholds.alert
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow("10.0.0.70", now + i), det(a + 0.05))
    assert inc is not None
    assert set(inc["related_domains"]) == {"evil.example.com", "cdn.evil.example.com"}
    # surfaced through the read endpoints too
    assert set(db.incident_by_id(inc["id"])["related_domains"]) == set(inc["related_domains"])
    listed = db.incidents(now - 3600, now + 60)
    mine = [r for r in listed if r["id"] == inc["id"]][0]
    assert set(mine["related_domains"]) == set(inc["related_domains"])
    # nothing was auto-blocked
    assert db.list_blocks() == []


def test_incident_without_domains_has_empty_related(policy: PolicyEngine, db):
    now = time.time()
    a = policy.settings.thresholds.alert
    inc = None
    for i in range(policy.settings.policy.min_flagged_flows):
        inc = policy.evaluate(flow("10.0.0.71", now + i), det(a + 0.05))
    assert inc is not None
    assert inc["related_domains"] == []
