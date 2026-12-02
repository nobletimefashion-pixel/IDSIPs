"""API shape: every endpoint the dashboard calls returns the documented JSON."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.settings import Settings

CONFIG_SRC = Path(__file__).resolve().parents[1] / "config.yaml"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("api")
    shutil.copy(CONFIG_SRC, tmp / "config.yaml")   # PUT /api/settings writes back
    s = Settings.load(tmp / "config.yaml")
    s.base_dir = tmp
    s.database.path = str(tmp / "api.db")
    s.notifications.webhook_url = ""
    app = create_app(s, mode="demo")
    with TestClient(app) as c:      # runs lifespan: seeds demo history, starts WS hub
        yield c


def test_health_reports_every_component(client: TestClient):
    h = client.get("/api/health").json()
    assert h["status"] in ("ok", "degraded", "down")
    assert h["demo"] is True
    assert h["dry_run"] is True
    for key in ("tshark", "suricata", "model", "database"):
        comp = h["components"][key]
        assert comp["status"] in ("ok", "degraded", "down")
        if comp["status"] != "ok":
            assert comp["reason"], f"{key} down without a reason"
    # no model file in the test env -> must be honestly down
    assert h["components"]["model"]["status"] == "down"


def test_summary_kpis_have_values_and_deltas(client: TestClient):
    s = client.get("/api/summary?range=24h").json()
    for key in ("flows_scored", "anomalies", "hosts_isolated",
                "suricata_alerts", "avg_detection_time"):
        assert key in s
        assert isinstance(s[key]["value"], (int, float)) or s[key]["value"] is None
    assert s["hosts_isolated"]["awaiting_approval"] >= 0
    assert s["flows_scored"]["value"] > 0            # demo seed is real rows


def test_anomaly_series_carries_thresholds(client: TestClient):
    a = client.get("/api/anomaly-series?range=24h").json()
    assert a["buckets"], "no anomaly buckets"
    assert {"ts", "max", "avg"} <= set(a["buckets"][0])
    assert 0 < a["thresholds"]["alert"] < a["thresholds"]["isolate"] <= 1


def test_attack_types_and_traffic_shapes(client: TestClient):
    at = client.get("/api/attack-types?range=24h").json()
    assert at["items"] and {"label", "count"} <= set(at["items"][0])

    tr = client.get("/api/traffic?range=24h").json()
    assert tr["buckets"] and {"ts", "inbound", "outbound"} <= set(tr["buckets"][0])

    ps = client.get("/api/protocol-split?range=24h").json()
    assert ps["items"]

    tb = client.get("/api/top-talkers?range=24h").json()
    assert tb["items"] and "inbound_mb" in tb["items"][0]


def test_top_sources_and_alerts_by_hour(client: TestClient):
    ts = client.get("/api/top-sources?range=24h").json()
    assert ts["items"] and {"ip", "count"} <= set(ts["items"][0])

    ah = client.get("/api/alerts-by-hour?range=24h").json()
    assert ah["buckets"] and {"ts", "ml", "suricata"} <= set(ah["buckets"][0])


def test_incidents_limit_and_action_endpoints(client: TestClient):
    inc = client.get("/api/incidents?range=24h&limit=3").json()
    assert len(inc["items"]) <= 3

    full = client.get("/api/incidents?range=7d&limit=500").json()["items"]
    awaiting = [i for i in full if i["status"] == "awaiting_approval"]
    isolated = [i for i in full if i["status"] == "isolated"]

    if awaiting:
        r = client.post(f"/api/incidents/{awaiting[0]['id']}/approve",
                        json={"analyst": "pytest"})
        assert r.status_code == 200
        assert r.json()["incident"]["status"] == "isolated"
        # approving twice must be rejected
        assert client.post(f"/api/incidents/{awaiting[0]['id']}/approve",
                           json={"analyst": "pytest"}).status_code == 409

    if isolated:
        r = client.post(f"/api/hosts/{isolated[0]['src_ip']}/release",
                        json={"analyst": "pytest"})
        assert r.status_code == 200

    # empty-body (no JSON) posts must be rejected outright - CSRF hardening
    assert client.post("/api/incidents/999999/approve").status_code == 422
    assert client.post("/api/incidents/999999/approve",
                       json={"analyst": "pytest"}).status_code == 409
    assert client.post("/api/hosts/not-an-ip/release",
                       json={"analyst": "pytest"}).status_code == 400


def test_users_and_ad_endpoints(client: TestClient):
    u = client.get("/api/users?range=24h").json()
    assert u["users"] and "ip" in u["users"][0]
    assert u["source"] in ("mock", "ldap", "winevent", "network clients")
    # mock provider is not a real directory; demo mode can still list generated
    # observed network clients and must label that source honestly.
    assert u["ad_connected"] is False
    if u["source"] == "network clients":
        assert u["network_clients"] is True
        assert u["current_user_only"] is False
    else:
        assert u["current_user_only"] is True
        assert len(u["users"]) == 1
        assert u["users"][0]["current_user"] is True
        assert u["users"][0]["user"]

    ad = client.get("/api/ad/activity?range=24h").json()
    assert ad["buckets"] and {"ts", "success", "failure", "lockout"} <= set(ad["buckets"][0])
    assert ad["demo"] is True

    lo = client.get("/api/ad/lockouts?range=24h").json()
    assert isinstance(lo["total"], int) and len(lo["items"]) <= 100

    fa = client.get("/api/ad/failures?range=24h").json()
    assert fa["items"]


def test_reports_summary_and_csv_export(client: TestClient):
    r = client.get("/api/reports/summary?range=24h").json()
    for key in ("flows_scored", "anomalies", "attack_breakdown", "top_sources"):
        assert key in r

    csv_resp = client.get("/api/reports/export.csv?what=flows&range=24h")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    header = csv_resp.text.splitlines()[0]
    assert "src_ip" in header


def test_settings_roundtrip_and_validation(client: TestClient):
    s = client.get("/api/settings").json()
    assert s["thresholds"]["alert"] < s["thresholds"]["isolate"]
    assert s["response"]["dry_run"] is True

    r = client.put("/api/settings", json={"thresholds": {"alert": 0.55}})
    assert r.status_code == 200
    assert client.get("/api/settings").json()["thresholds"]["alert"] == 0.55

    # restore
    assert client.put("/api/settings", json={"thresholds": {"alert": 0.6}}).status_code == 200
    # out-of-range values must be rejected, not silently applied
    bad = client.put("/api/settings", json={"thresholds": {"alert": 7}})
    assert bad.status_code in (400, 422)

    # theme roundtrip + validation
    assert s["ui"]["theme"] in ("light", "hacker")
    r = client.put("/api/settings", json={"ui": {"theme": "hacker"}})
    assert r.status_code == 200
    assert client.get("/api/settings").json()["ui"]["theme"] == "hacker"
    assert client.put("/api/settings", json={"ui": {"theme": "neon"}}).status_code in (400, 422)
    assert client.put("/api/settings", json={"ui": {"theme": "light"}}).status_code == 200

    # native_window roundtrip + validation (restore the original value)
    orig_native = s["ui"]["native_window"]
    assert isinstance(orig_native, bool)
    r = client.put("/api/settings", json={"ui": {"native_window": not orig_native}})
    assert r.status_code == 200
    assert client.get("/api/settings").json()["ui"]["native_window"] is (not orig_native)
    assert client.put("/api/settings", json={"ui": {"native_window": "banana"}}).status_code in (400, 422)
    assert client.put("/api/settings", json={"ui": {"native_window": orig_native}}).status_code == 200


def test_bad_range_is_400(client: TestClient):
    assert client.get("/api/summary?range=99h").status_code == 400


def test_static_dashboard_is_served(client: TestClient):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SentinelNet" in r.text
    for asset in ("/app.js", "/app.css", "/vendor/chart.umd.js"):
        assert client.get(asset).status_code == 200


def test_websocket_hello(client: TestClient):
    with client.websocket_connect("/ws/live") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "hello"
        assert msg["data"]["demo"] is True
        assert "health" in msg["data"]
        assert "thresholds" in msg["data"]
        assert isinstance(msg["data"]["recent_incidents"], list)


# ------------------------------------------------- topology / domains endpoints
def test_topology_endpoint_shape(client: TestClient):
    t = client.get("/api/topology").json()
    assert {"platform", "adapter", "dry_run", "topology", "inline_effective",
            "note", "interface", "monitored_subnet"} <= set(t)
    assert t["dry_run"] is True
    # a dry-run adapter can never actually block - the endpoint must say so
    assert t["inline_effective"] is False
    assert t["topology"] in ("auto", "passive", "inline")


def test_health_carries_topology_honesty(client: TestClient):
    """The health 'response' component exposes inline_effective + topology."""
    h = client.get("/api/health").json()
    comp = h["components"]["response"]
    assert "inline_effective" in comp and "topology" in comp
    assert comp["status"] in ("ok", "degraded", "down")


def test_domains_endpoint_shape(client: TestClient):
    d = client.get("/api/domains?range=24h").json()
    assert "items" in d and "tracked" in d
    assert d["evidence"] == "network_contact"
    assert "cannot establish" in d["warning"]
    for item in d["items"]:
        assert {"domain", "source", "count", "clients", "last_seen"} <= set(item)


def test_visited_sites_is_separate_and_empty_without_browser_events(client: TestClient):
    visits = client.get("/api/visited-sites?range=24h").json()
    assert visits["items"] == []
    assert visits["evidence"] == "browser_verified"
    assert visits["available"] is False
    # The demo generator's packet-derived domains must not become visits.
    assert client.get("/api/domains?range=24h").json()["items"]


def test_browser_pairing_and_verified_visit_ingestion(client: TestClient):
    code_response = client.post("/api/browser/pair-code")
    assert code_response.status_code == 200
    code = code_response.json()["pairing_code"]
    headers = {"Origin": "chrome-extension://test-extension"}
    paired = client.post("/api/browser/pair", json={"code": code}, headers=headers)
    assert paired.status_code == 200
    token = paired.json()["extension_token"]
    event = {"schema_version": 1, "event_type": "browser_activity", "browser": "chromium",
             "tab_ref": "tab-opaque-1", "top_level_origin": "https://news.example.co.uk/",
             "active_tab": True, "window_focused": True, "document_visible": True,
             "media": {"state": "playing", "provider_domain": "video.example", "is_embedded": True,
                       "measured_active_playback_seconds": 12}}
    response = client.post("/api/browser/event", json=event,
                           headers={**headers, "Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    visits = client.get("/api/visited-sites?range=24h").json()
    assert len(visits["items"]) == 1
    assert visits["items"][0]["domain"] == "news.example.co.uk"
    assert visits["items"][0]["provider_domain"] == "video.example"
    # A network contact, even for the same domain, remains a separate record.
    assert client.get("/api/domains?range=24h").json()["evidence"] == "network_contact"


def test_browser_event_requires_paired_extension_and_strips_url_components(client: TestClient):
    headers = {"Origin": "chrome-extension://test-extension", "Authorization": "Bearer bad"}
    event = {"schema_version": 1, "tab_ref": "1", "top_level_origin": "https://example.com/path?secret=x",
             "active_tab": True, "window_focused": True, "document_visible": True}
    assert client.post("/api/browser/event", json=event, headers=headers).status_code == 401
    paired = client.post("/api/browser/pair", json={"code": client.post('/api/browser/pair-code').json()['pairing_code']}, headers={"Origin":"chrome-extension://test-extension"})
    token=paired.json()["extension_token"]
    response=client.post("/api/browser/event",json=event,headers={**headers,"Authorization":f"Bearer {token}"})
    assert response.status_code == 422


def test_browser_extension_heartbeat_and_disconnect(client: TestClient):
    code = client.post("/api/browser/pair-code").json()["pairing_code"]
    origin = {"Origin":"moz-extension://test-extension"}
    pair = client.post("/api/browser/pair", json={"code":code}, headers=origin)
    token=pair.json()["extension_token"]
    assert client.post("/api/browser/heartbeat",headers={**origin,"Authorization":f"Bearer {token}"}).status_code==200
    assert client.get("/api/browser/status").json()["status"]=="connected"
    assert client.post("/api/browser/disconnect").status_code==200
    assert client.get("/api/browser/status").json()["status"]=="disconnected"


def test_host_domains_endpoint(client: TestClient):
    r = client.get("/api/hosts/10.0.0.50/domains")
    assert r.status_code == 200
    assert "items" in r.json()
    assert client.get("/api/hosts/not-an-ip/domains").status_code == 400


# ------------------------------------------------------------ simulate endpoint
def test_simulate_run_validation_errors(client: TestClient):
    assert client.post("/api/simulate/run",
                       json={"scenario": "nope"}).status_code == 400
    # no model in the test env -> a run without a forced score is a 400
    assert client.post("/api/simulate/run", json={"scenario": "all"}).status_code == 400
    # out-of-range / non-numeric scores
    assert client.post("/api/simulate/run",
                       json={"score": 1.7}).status_code == 400
    assert client.post("/api/simulate/run",
                       json={"score": "abc"}).status_code == 400


def test_simulate_run_forced_score_then_cleanup(client: TestClient):
    """Forced-score run is deterministic, records real rows, and self-cleans.

    The /api/simulate/run handler purges its own rows before responding, so a
    successful run must leave NO 192.0.2.x trace behind - and the separate
    /api/simulate/cleanup endpoint is an idempotent safety net for crashes.
    """
    r = client.post("/api/simulate/run", json={"scenario": "all", "score": 0.9})
    assert r.status_code == 200
    rep = r.json()
    assert rep["ok"] is True
    assert rep["used_model"] is False
    assert sum(x["flows"] for x in rep["results"]) == 140
    assert all(c["ok"] for c in rep["checks"])
    # the report proves domains were captured (40) then purged by the run itself
    assert rep["cleanup"]["purged_rows"]["domains"] == 40
    assert rep["cleanup"]["purged_rows"]["flows"] == 140

    # self-cleaned: no TEST-NET-1 client remains visible through the API
    d = client.get("/api/domains?range=24h").json()
    assert not [i for i in d["items"]
                if any(c.startswith("192.0.2.") for c in i["clients"])]

    # cleanup endpoint: idempotent, nothing left to purge, no residual rules
    c = client.post("/api/simulate/cleanup").json()
    assert c["residual_test_after"] == []
    assert c["residual_after"] == []
    assert c["purged_rows"]["domains"] == 0
    assert c["purged_rows"]["flows"] == 0


# ---------------------------------------------------- blocklist / isolate / sites
def test_blocklist_crud_via_api(client: TestClient):
    # starts empty
    assert client.get("/api/blocklist").json()["items"] == []

    r = client.post("/api/blocklist",
                    json={"domain": "WWW.Bad-Example.COM.", "reason": "demo"})
    assert r.status_code == 200
    entry = r.json()["entry"]
    assert entry["domain"] == "bad-example.com"     # normalized
    assert entry["scope"] == "all"

    r = client.post("/api/blocklist",
                    json={"domain": "ads.example.net", "scope": "192.168.137.20"})
    assert r.status_code == 200
    assert r.json()["entry"]["scope"] == "192.168.137.20"

    items = client.get("/api/blocklist").json()["items"]
    assert {(i["domain"], i["scope"]) for i in items} == {
        ("bad-example.com", "all"), ("ads.example.net", "192.168.137.20")}

    # invalid input -> 400, not stored
    assert client.post("/api/blocklist", json={"domain": "not a domain"}).status_code == 400
    assert client.post("/api/blocklist",
                       json={"domain": "ok.com", "scope": "nope"}).status_code == 400
    assert len(client.get("/api/blocklist").json()["items"]) == 2

    # delete via query params, then via JSON body
    r = client.delete("/api/blocklist", params={"domain": "bad-example.com"})
    assert r.status_code == 200 and r.json()["ok"] is True
    r = client.request("DELETE", "/api/blocklist",
                       json={"domain": "ads.example.net", "scope": "192.168.137.20"})
    assert r.status_code == 200
    assert client.get("/api/blocklist").json()["items"] == []
    # deleting a missing entry -> 404
    assert client.delete("/api/blocklist", params={"domain": "gone.com"}).status_code == 404
    # empty delete -> 400
    assert client.delete("/api/blocklist").status_code == 400


def test_isolate_endpoint_validation_and_audit(client: TestClient):
    import time as _t

    def _now() -> float:
        return _t.time()

    # invalid IP
    assert client.post("/api/hosts/not-an-ip/isolate", json={}).status_code == 400
    # whitelisted IP (config.yaml whitelist 10.0.0.1) -> 400, never isolated
    assert client.post("/api/hosts/10.0.0.1/isolate", json={}).status_code == 400
    # the monitored-subnet gateway (192.168.137.1) is protected too
    assert client.post("/api/hosts/192.168.137.1/isolate", json={}).status_code == 400

    # a real client IP isolates (dry-run in tests: state only, audit row written)
    r = client.post("/api/hosts/192.168.137.20/isolate", json={"reason": "demo test"})
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert "demo test" in r.json()["detail"]
    db0 = client.app.state.pipeline.db
    db0.upsert_host({"ip": "192.168.137.20", "last_seen": _now(), "status": "active",
                     "risk": 0.0, "flagged_flows": 0, "isolated_until": None})
    r = client.post("/api/hosts/192.168.137.20/isolate", json={"reason": "demo test"})
    assert r.status_code == 200
    host = r.json()["host"]
    assert host is not None
    assert host["status"] == "isolated"
    assert host["isolated_until"] is not None

    # actions_audit row written with actor "analyst" and dry_run flag
    db = client.app.state.pipeline.db
    row = db.query_one(
        "SELECT * FROM actions_audit WHERE ip=? AND action='isolate' "
        "ORDER BY ts DESC LIMIT 1", ("192.168.137.20",))
    assert row is not None
    assert row["actor"] == "analyst"
    assert row["dry_run"] == 1          # test config keeps dry_run true
    assert "demo test" in (row["detail"] or "")

    r = client.post("/api/hosts/192.168.137.20/release", json={"analyst": "pytest"})
    assert r.status_code == 200


def test_traffic_sites_endpoint(client: TestClient):
    # seed a monitored-subnet client + an out-of-subnet source directly
    import time as _t
    app = client.app
    db = app.state.pipeline.db
    now = _t.time()
    db.insert_domain(now - 10, "192.168.137.20", "www.example.com", "dns")
    db.insert_domain(now - 5, "192.168.137.20", "api.example.com", "sni")
    db.insert_domain(now - 5, "192.168.137.20", "www.example.com", "http")
    db.insert_domain(now - 5, "8.8.8.8", "outside.example.org", "dns")
    db.upsert_host({"ip": "192.168.137.20", "mac": "AA:BB:CC:DD:EE:FF",
                    "last_seen": now, "status": "active", "risk": 0.0,
                    "flagged_flows": 0, "isolated_until": None})

    # block one domain for this client only
    assert client.post("/api/blocklist",
                       json={"domain": "example.com", "scope": "192.168.137.20"}
                       ).status_code == 200

    r = client.get("/api/traffic/sites?range=24h")
    assert r.status_code == 200
    body = r.json()
    assert body["evidence"] == "network_contact"
    assert "not verified visits" in body["warning"]
    items = body["items"]
    # only the monitored-subnet client is listed
    assert items and all(i["src_ip"] == "192.168.137.20" for i in items)
    # subdomains collapse to the registrable site: one row for example.com
    by_dom = {i["domain"]: i for i in items}
    assert set(by_dom) == {"example.com"}
    row = by_dom["example.com"]
    assert row["hits"] == 3
    assert set(row["subdomains"]) == {"www.example.com", "api.example.com"}
    assert row["source"] == "http"          # strongest evidence wins
    assert row["background"] is False
    assert (row["mac"] or "").lower() == "aa:bb:cc:dd:ee:ff"
    assert row["blocked"] is True           # example.com blocked for this client
    # newest first
    assert items[0]["last_seen"] >= items[-1]["last_seen"]
    # bad range -> 400
    assert client.get("/api/traffic/sites?range=99h").status_code == 400

    # cleanup
    assert client.delete("/api/blocklist",
                         params={"domain": "example.com",
                                 "scope": "192.168.137.20"}).status_code == 200


def test_traffic_sites_collapses_subdomains_and_filters_background(client: TestClient):
    """A youtube.com visit must surface as ONE youtube.com row, not a dozen
    CDN/tracker rows; background stays hidden unless background=true."""
    import time as _t
    db = client.app.state.pipeline.db
    now = _t.time()
    ip = "192.168.137.30"
    # the actual site the client asked for
    db.insert_domain(now - 30, ip, "youtube.com", "dns")
    db.insert_domain(now - 20, ip, "www.youtube.com", "sni")
    db.insert_domain(now - 10, ip, "m.youtube.com", "sni")
    # CDN / OS / tracking noise from the same visit
    db.insert_domain(now - 10, ip, "cdn.jsdelivr.net", "dns")
    db.insert_domain(now - 10, ip, "fonts.gstatic.com", "dns")
    db.insert_domain(now - 10, ip, "www.google-analytics.com", "dns")
    db.insert_domain(now - 10, ip, "static.doubleclick.net", "dns")

    body = client.get("/api/traffic/sites?range=24h").json()
    sites = {i["domain"]: i for i in body["items"] if i["src_ip"] == ip}
    # only the user-facing site survives the default filter
    assert set(sites) == {"youtube.com"}
    yt = sites["youtube.com"]
    assert set(yt["subdomains"]) == {"youtube.com", "www.youtube.com", "m.youtube.com"}
    assert yt["source"] == "sni"
    assert yt["background"] is False
    assert yt["hits"] == 3

    # background=true reveals the CDN/OS/tracking contacts, flagged as such
    body_bg = client.get("/api/traffic/sites?range=24h&background=1").json()
    bg = {i["domain"]: i for i in body_bg["items"] if i["src_ip"] == ip}
    assert {"youtube.com", "jsdelivr.net", "gstatic.com",
            "google-analytics.com", "doubleclick.net"} <= set(bg)
    assert bg["google-analytics.com"]["background"] is True
    assert bg["gstatic.com"]["background"] is True
    assert bg["jsdelivr.net"]["background"] is True
    assert bg["youtube.com"]["background"] is False


def test_registrable_domain_handles_multi_label_suffixes():
    from backend.domains import registrable_domain, is_background, evidence_rank

    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("foo.github.io") == "foo.github.io"   # shared hosting
    assert registrable_domain("cdn.deep.sub.example.com") == "example.com"
    assert registrable_domain("example.com") == "example.com"
    # SNI/Host is user-facing even on a CDN address; DNS-only CDN is background
    assert is_background("cdn.cloudflare.net", "dns") is True
    assert is_background("cdn.cloudflare.net", "sni") is False
    assert is_background("www.google-analytics.com", "dns") is True
    assert evidence_rank("http") > evidence_rank("sni") > evidence_rank("dns")
