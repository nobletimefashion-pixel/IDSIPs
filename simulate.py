#!/usr/bin/env python3
"""SentinelNet simulation & verification harness (safe, repeatable, self-cleaning).

Runs SAFE simulated traffic through the REAL pipeline components
(FlowAggregator -> model -> policy -> db -> domain tracker) and verifies
the detection/response transitions, then ALWAYS cleans up:

  * simulated hosts use RFC 5737 TEST-NET-1 (192.0.2.x) - reserved for
    documentation, never a real address
  * dry-run is forced (no firewall is ever touched unless you pass
    --allow-live, which still only releases after the run)
  * cleanup: releases simulated isolations, purges all 192.0.2.x rows
    (flows/alerts/incidents/audit/domains/hosts) and removes any residual
    SentinelNet firewall rules

Two ways to run:

  1. Against the RUNNING dashboard (recommended - the UI updates live):
         python run.py --demo        # terminal 1
         python simulate.py run --api http://127.0.0.1:8080
     (with an API token set:  export SENTINELNET_API_TOKEN=... )

  2. In-process, fully isolated (no server needed, temp db):
         python simulate.py run                 # uses config.yaml, temp db
         python simulate.py run --score 0.9     # deterministic policy test
         python simulate.py run --scenario port_scan --score 0.9

  Cleanup of any leftovers (safe to run repeatedly):
         python simulate.py cleanup

Exit code 0 = every verification check passed.
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
import tempfile
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

SCENARIO_HELP = {
    "benign": "normal HTTP/DNS/TLS browsing (expect: low scores, no incident)",
    "port_scan": "TCP connect scan (expect: PortScan-class flows)",
    "web_attack": "SQLi/XSS/traversal probes (expect: Web Attack flows)",
    "dos_burst": "rapid connect/close burst (expect: DoS-class flows)",
    "dns_anomaly": "high-rate DNS queries (expect: many domain events)",
    "suricata_alert": "inject a SIMULATE-prefixed eve.json alert",
    "all": "benign + suricata_alert + port_scan + web_attack + dos_burst + dns_anomaly",
}


def _banner(title: str) -> None:
    line = "=" * 68
    print(f"\n{line}\n  {title}\n{line}")


def _print_report(rep: dict) -> int:
    _banner("SIMULATION REPORT")
    print(f"  mode          : {'live model' if rep.get('used_model') else 'forced scores'}")
    print(f"  elapsed       : {rep.get('elapsed_s', 0)}s")
    for r in rep.get("results", []):
        inc = r.get("incident")
        inc_s = (f"incident #{inc['id']} [{inc['status']}] "
                 f"score={inc['max_score']} flows={inc['flow_count']}") if inc else "no incident"
        print(f"\n  [{r['scenario']}]")
        print(f"    flows={r['flows']}  packets={r['packets']}  alerts={r['alerts']}")
        print(f"    {inc_s}")
        if r.get("host_status"):
            print(f"    host state: {r['host_status']}")
        if r.get("note"):
            print(f"    note: {r['note']}")

    print("\n  verification:")
    failed = 0
    for c in rep.get("checks", []):
        mark = "PASS" if c["ok"] else "FAIL"
        if not c["ok"]:
            failed += 1
        print(f"    [{mark}] {c['name']:<28} {c.get('detail', '')}")

    cl = rep.get("cleanup", {})
    print("\n  cleanup:")
    print(f"    purged rows   : {cl.get('purged_rows', {})}")
    if cl.get("released"):
        print(f"    released      : {cl['released']}")
    print(f"    adapter       : {cl.get('adapter_cleanup', 'n/a')}")
    print(f"    residual rules: {cl.get('residual_after') or 'none'}")

    _banner("RESULT: " + ("ALL CHECKS PASSED" if rep.get("ok") else f"{failed} CHECK(S) FAILED"))
    return 0 if rep.get("ok") else 1


# ------------------------------------------------------------------ against a
def run_against_api(api: str, scenario: str, score: float | None,
                    token: str | None) -> dict:
    """POST /api/simulate/run on a live SentinelNet backend."""
    body = json.dumps({"scenario": scenario, "score": score}).encode("utf-8")
    req = urllib.request.Request(
        api.rstrip("/") + "/api/simulate/run",
        data=body,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:400]
        print(f"API error {e.code}: {detail}", file=sys.stderr)
        sys.exit(2)
    except urllib.error.URLError as e:
        print(f"cannot reach {api}: {e.reason} "
              f"(start the backend first, e.g. `python run.py --demo`)", file=sys.stderr)
        sys.exit(2)


# --------------------------------------------------------------- in-process
def run_in_process(config: str, scenario: str, score: float | None,
                   keep: bool, allow_live: bool) -> dict:
    """Build a throwaway Pipeline (temp db, forced dry-run) and simulate."""
    from backend.pipeline import Pipeline
    from backend.settings import Settings
    from backend.simulation import Simulator

    settings = Settings.load(config)

    # isolated environment: temp db next to the real data dir
    workdir = settings.resolve("data") / "simulate"
    workdir.mkdir(parents=True, exist_ok=True)
    db_file = workdir / f"sim-{__import__('os').getpid()}.db"
    settings.database.path = str(db_file)
    settings.notifications.webhook_url = ""       # never hit the network
    if not allow_live:
        settings.response.dry_run = True

    pipeline = Pipeline(settings, mode="live")   # constructed, NOT started
    try:
        sim = Simulator(pipeline, settings, score=score,
                        allow_live=allow_live)
        report = sim.run([scenario])
        report.cleanup = sim.cleanup(report)
        return report.as_dict()
    finally:
        try:
            pipeline.stop()
        except Exception:
            logging.getLogger("sentinelnet.simulate").exception(
                "pipeline stop failed")
        if not keep:
            for suffix in ("", "-wal", "-shm"):
                try:
                    Path(str(db_file) + suffix).unlink(missing_ok=True)
                except OSError:
                    pass


# ------------------------------------------------------------------- cleanup
def run_cleanup(config: str) -> dict:
    """Remove residual rules + purge test rows from the configured db."""
    from backend.response.base import build_adapter
    from backend.settings import Settings

    settings = Settings.load(config)
    out: dict = {}
    if settings.db_path.exists():
        from backend.db import Database

        db = Database(settings.db_path, settings.database.retention_days)
        try:
            out["purged_rows"] = db.purge_test_artifacts("192.0.2.")
        finally:
            db.close()
    else:
        out["purged_rows"] = "database not present - skipped"

    from backend.simulation import TEST_NET_PREFIX

    adapter = build_adapter(settings.response.adapter,
                            dry_run=settings.response.dry_run,
                            state_dir=settings.resolve("data/isolation"))
    residual = adapter.residual_rules()
    out["residual_before"] = residual
    # Release ONLY test-IP rules - a blanket cleanup_all in live mode would
    # also release isolations for real hosts.
    test_rules = [ip for ip in residual if ip.startswith(TEST_NET_PREFIX)]
    if test_rules:
        details: list[str] = []
        ok = True
        for ip in test_rules:
            applied, d = adapter.release(ip)
            details.append(f"{ip}: {d}")
            ok = ok and applied
        out["adapter_ok"], out["adapter_cleanup"] = ok, "; ".join(details)
    else:
        out["adapter_ok"], out["adapter_cleanup"] = True, "no residual test isolation rules"
    out["residual_after"] = adapter.residual_rules()
    return out


# --------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", default=str(BASE / "config.yaml"))
    sub = p.add_subparsers(dest="cmd", required=True)

    prun = sub.add_parser("run", help="run a simulation scenario")
    prun.add_argument("--api", metavar="URL",
                      help="run against a live backend (e.g. http://127.0.0.1:8080); "
                           "default: in-process with a temp db")
    prun.add_argument("--scenario", default="all", choices=sorted(SCENARIO_HELP),
                      help="which pattern to generate (default: all)")
    prun.add_argument("--score", type=float, default=None,
                      help="force this attack score on every simulated flow "
                           "(deterministic policy test; default: live model)")
    prun.add_argument("--allow-live", action="store_true",
                      help="DANGER: do not force dry-run (in-process mode only; "
                           "cleanup still releases + removes rules afterwards)")
    prun.add_argument("--keep", action="store_true",
                      help="keep the temp db for inspection")
    prun.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("cleanup", help="remove residual rules + purge test rows")

    args = p.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if getattr(args, "verbose", False) else logging.WARNING,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    if args.cmd == "cleanup":
        out = run_cleanup(args.config)
        _banner("CLEANUP COMPLETE")
        print(json.dumps(out, indent=2, default=str))
        ok = out.get("adapter_ok", True) and not out.get("residual_after")
        return 0 if ok else 1

    # run
    _banner(f"SIMULATE  scenario={args.scenario}"
            + (f"  score={args.score}" if args.score is not None else "")
            + ("  (live API)" if args.api else "  (in-process, temp db)"))
    print(f"  {SCENARIO_HELP[args.scenario]}")
    print("  safety: TEST-NET-1 IPs only"
          + ("" if args.api else
             (", dry-run FORCED" if not args.allow_live
              else ", LIVE ISOLATION ALLOWED (cleanup still releases)")))

    try:
        if args.api:
            import os

            rep = run_against_api(
                args.api, args.scenario, args.score,
                os.environ.get("SENTINELNET_API_TOKEN"))
        else:
            rep = run_in_process(args.config, args.scenario, args.score,
                                 keep=args.keep, allow_live=args.allow_live)
    except RuntimeError as e:
        print(f"simulation aborted: {e}", file=sys.stderr)
        return 2

    return _print_report(rep)


if __name__ == "__main__":
    raise SystemExit(main())
