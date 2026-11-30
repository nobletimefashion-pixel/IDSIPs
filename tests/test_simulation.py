"""Simulation harness: forced-score policy paths, verification checks,
safety (TEST-NET-1, dry-run forced, adapter state isolation) and the
guaranteed cleanup (rows purged, no residual rules, adapter restored).

Every test builds a throwaway Pipeline (temp db, model absent -> detector
honestly unavailable) and runs the REAL Simulator + _record_flow path.
"""
from __future__ import annotations

import pytest

from backend.pipeline import Pipeline
from backend.simulation import (
    ATTACKER_IP,
    TEST_NET_PREFIX,
    Simulator,
)

TEST_TABLES = (
    ("flows", "src_ip"),
    ("suricata_alerts", "src_ip"),
    ("incidents", "src_ip"),
    ("actions_audit", "ip"),
    ("domains", "src_ip"),
    ("hosts", "ip"),
)


@pytest.fixture
def pipeline(settings):
    p = Pipeline(settings, mode="live")   # constructed, never started
    yield p
    p.stop()


def assert_no_test_rows(db):
    for table, col in TEST_TABLES:
        n = db.scalar(f"SELECT COUNT(*) FROM {table} WHERE {col} LIKE ?",
                      (TEST_NET_PREFIX + "%",))
        assert n == 0, f"{table} still holds {n} test rows"


def check_map(report) -> dict:
    return {c["name"]: c for c in report.checks}


# -------------------------------------------------------------------- safety
def test_no_model_and_no_score_raises_friendly_error(settings, pipeline):
    with pytest.raises(RuntimeError, match="score"):
        Simulator(pipeline, settings, score=None, allow_live=False)


def test_dry_run_forced_and_state_dir_repointed(settings, pipeline):
    live_dir = pipeline.adapter.state_dir       # the LIVE state dir
    assert live_dir == settings.resolve("data/isolation")
    pipeline.adapter.dry_run = False            # pretend the operator went live

    sim = Simulator(pipeline, settings, score=0.9, allow_live=False)
    # the Simulator rebinds the (shared) adapter away from the live state dir
    assert pipeline.adapter.dry_run is True     # forced back on
    assert pipeline.adapter.state_dir == sim._sim_state_dir
    assert pipeline.adapter.state_dir != live_dir
    assert sim._sim_state_dir.name.startswith("isolation-")

    try:
        report = sim.run(["benign"])
        sim.cleanup(report)
    finally:
        # cleanup restores BOTH the live dry-run flag and the live state dir
        assert pipeline.adapter.dry_run is False
        assert pipeline.adapter.state_dir == live_dir
        # and the per-sim state dir is dropped
        assert not sim._sim_state_dir.exists()


# ------------------------------------------------------------- forced scores
def test_forced_high_score_full_run_and_cleanup(settings, pipeline):
    sim = Simulator(pipeline, settings, score=0.9, allow_live=False)
    report = sim.run(["all"])
    # capture the transition state BEFORE cleanup purges the rows
    inc_row = pipeline.db.query_one(
        "SELECT * FROM incidents WHERE src_ip=? ORDER BY ts DESC LIMIT 1",
        (ATTACKER_IP,))
    host_row = pipeline.db.query_one(
        "SELECT status FROM hosts WHERE ip=?", (ATTACKER_IP,))
    report.cleanup = sim.cleanup(report)

    assert report.ok is True, report.checks
    assert report.used_model is False
    d = report.as_dict()

    names = [r["scenario"] for r in d["results"]]
    assert names == ["benign", "suricata_alert", "port_scan", "web_attack",
                     "dos_burst", "dns_anomaly"]
    assert sum(r["flows"] for r in d["results"]) == 140

    cm = check_map(report)
    for name in ("flows_recorded", "domains_captured", "incident_created",
                 "isolation_transition", "host_isolated_state",
                 "dry_run_recorded", "suricata_alert_ingested",
                 "cleanup_complete"):
        assert cm[name]["ok"], f"{name}: {cm[name]['detail']}"

    # the attacker really went through the incident -> isolated transition
    assert inc_row["status"] == "isolated"
    assert host_row["status"] == "isolated"
    # the last scenario result carried the live host state
    assert d["results"][-1]["host_status"] == "isolated"

    # cleanup: every table purged, no residual rules, sim state dir dropped
    assert report.cleanup["purged_rows"]["flows"] > 0
    assert report.cleanup["purged_rows"]["domains"] > 0
    assert report.cleanup["residual_after"] == []
    assert_no_test_rows(pipeline.db)

    # the LIVE adapter is restored (dry-run + state dir) and the per-sim
    # state dir is removed
    assert pipeline.adapter.dry_run is True      # original value restored
    assert pipeline.adapter.state_dir == settings.resolve("data/isolation")
    sim_dirs = list(settings.resolve("data/simulate").glob("isolation-*"))
    assert sim_dirs == []
    # and the live isolation state dir (if any) was never written by the sim
    live_state = settings.resolve("data/isolation") / "isolation_state.json"
    if live_state.exists():
        import json
        assert ATTACKER_IP not in json.loads(
            live_state.read_text(encoding="utf-8"))["isolated"]


def test_forced_medium_score_awaits_approval(settings, pipeline):
    sim = Simulator(pipeline, settings, score=0.7)   # alert <= x < isolate
    report = sim.run(["port_scan"])
    # capture before cleanup purges the incident
    inc_row = pipeline.db.query_one(
        "SELECT * FROM incidents WHERE src_ip=? ORDER BY ts DESC LIMIT 1",
        (ATTACKER_IP,))
    report.cleanup = sim.cleanup(report)

    cm = check_map(report)
    assert report.ok is True, report.checks
    assert cm["incident_created"]["ok"]
    assert "awaiting_approval" in cm["incident_created"]["detail"]
    # no isolation checks at this tier
    assert "isolation_transition" not in cm

    assert inc_row["status"] == "awaiting_approval"
    # the awaiting incident is purged by cleanup too
    assert report.cleanup["purged_rows"]["incidents"] >= 1
    assert_no_test_rows(pipeline.db)


def test_low_score_below_alert_creates_no_incident(settings, pipeline):
    sim = Simulator(pipeline, settings, score=0.3)   # below the alert tier
    report = sim.run(["benign"])
    report.cleanup = sim.cleanup(report)

    cm = check_map(report)
    assert report.ok is True, report.checks
    assert cm["no_incident_below_threshold"]["ok"]
    # flows and domains were still recorded (honest, not skipped)
    assert cm["flows_recorded"]["ok"]
    assert cm["domains_captured"]["ok"]
    assert pipeline.db.scalar("SELECT COUNT(*) FROM incidents") == 0
    assert_no_test_rows(pipeline.db)


def test_whitelisted_attacker_is_logged_never_isolated(settings, pipeline):
    settings.response.whitelist.append(ATTACKER_IP)
    sim = Simulator(pipeline, settings, score=0.9)
    report = sim.run(["port_scan"])
    # capture before cleanup purges the rows
    inc_row = pipeline.db.query_one(
        "SELECT * FROM incidents WHERE src_ip=? ORDER BY ts DESC LIMIT 1",
        (ATTACKER_IP,))
    skip_row = pipeline.db.query_one(
        "SELECT * FROM actions_audit WHERE ip=? AND action='skip_whitelist' "
        "LIMIT 1", (ATTACKER_IP,))
    host_row = pipeline.db.query_one("SELECT status FROM hosts WHERE ip=?",
                                     (ATTACKER_IP,))
    report.cleanup = sim.cleanup(report)

    cm = check_map(report)
    assert report.ok is True, report.checks
    assert "isolation_transition" not in cm        # skipped by design

    assert inc_row["status"] == "logged"
    assert skip_row is not None
    assert host_row["status"] != "isolated"
    assert_no_test_rows(pipeline.db)


def test_unknown_scenario_fails_the_report(settings, pipeline):
    sim = Simulator(pipeline, settings, score=0.9)
    report = sim.run(["nonsense"])
    report.cleanup = sim.cleanup(report)

    assert report.ok is False
    cm = check_map(report)
    assert cm["scenario:nonsense"]["ok"] is False
    assert cm["cleanup_complete"]["ok"] is True    # cleanup still honest
    assert_no_test_rows(pipeline.db)


# ------------------------------------------------------------ API contract
def test_report_as_dict_shape(settings, pipeline):
    sim = Simulator(pipeline, settings, score=0.9)
    report = sim.run(["port_scan"])
    report.cleanup = sim.cleanup(report)
    d = report.as_dict()
    assert set(d) == {"ok", "used_model", "elapsed_s", "results", "checks",
                      "cleanup"}
    r = d["results"][0]
    assert set(r) == {"scenario", "flows", "packets", "alerts", "incident",
                      "host_status", "note"}
    for c in d["checks"]:
        assert set(c) == {"name", "ok", "detail"}
    assert d["cleanup"]["adapter_ok"] is True
    assert_no_test_rows(pipeline.db)
