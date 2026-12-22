"""Exposure-drift alerting + first-party external posture score / grade / trend.

Covers: (1) drift events — new port / new subdomain / new finding on a known
asset, and reopened-finding detection; (2) identical snapshots → no drift (and
first snapshot = baseline); (3) posture score drops when criticals are added and
recovers when they are remediated, with correct A–F grade boundaries; (4) the
posture-score trend appends and orders by time. All offline — no network.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta

import pytest
from fastapi.testclient import TestClient

from pentestiq.analytics import (AlertConfig, build_exposure_snapshot, compute_drift,
                                 send_drift_alert, posture_score, posture_grade,
                                 posture_score_trend, compute_posture, trend_series)
from pentestiq.models import (Finding, Asset, AssetType, Severity, FindingStatus,
                              Engagement, Scope)
from pentestiq.api.app import create_app
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
from pentestiq.auth.service import AuthService

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


class _Rec:
    def __init__(self, eng, status="completed"):
        self.engagement = eng
        self.status = status


def _eng(findings):
    e = Engagement(name="e", scope=Scope(name="s"),
                   assets=[Asset(type=AssetType.WEB, identifier="app.example.com")])
    e.add_findings(findings)
    return e


def _f(title, sev, ident="app.example.com", **kw):
    return Finding(asset=Asset(type=AssetType.WEB, identifier=ident),
                   title=title, severity=sev, **kw)


def _asset(ident, inet=True, ports=None, kind=None):
    d = {"identifier": ident, "internet_facing": inet, "ports": ports or []}
    if kind:
        d["kind"] = kind
    return d


# ======================================================================= (1)
def test_drift_new_port_subdomain_and_finding():
    prev = build_exposure_snapshot(
        findings=[_f("XSS", Severity.HIGH, location="/x")],
        assets=[_asset("app.example.com", ports=[443])],
        ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(
        findings=[_f("XSS", Severity.HIGH, location="/x"),       # persisting
                  _f("SQLi", Severity.HIGH, location="/s")],      # NEW on known asset
        assets=[_asset("app.example.com", ports=[443, 8080]),     # NEW port 8080
                _asset("api.example.com", ports=[443], kind="subdomain")],  # NEW subdomain
        ts="2026-01-02T00:00:00+00:00")

    events = compute_drift(prev, cur, AlertConfig(only_internet_facing=True,
                                                  min_severity="high"))
    kinds = {e["kind"] for e in events}
    assert kinds == {"new_subdomain", "new_open_port", "new_finding"}
    assert len(events) == 3
    port_ev = next(e for e in events if e["kind"] == "new_open_port")
    assert "8080" in port_ev["title"] and port_ev["asset"] == "app.example.com"
    sub_ev = next(e for e in events if e["kind"] == "new_subdomain")
    assert sub_ev["asset"] == "api.example.com" and sub_ev["internet_facing"]
    new_fv = next(e for e in events if e["kind"] == "new_finding")
    assert new_fv["title"] == "SQLi"


def test_drift_risky_port_rated_high():
    prev = build_exposure_snapshot(assets=[_asset("db.example.com", ports=[])],
                                   ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(assets=[_asset("db.example.com", ports=[3389])],
                                  ts="2026-01-02T00:00:00+00:00")
    ev = compute_drift(prev, cur, AlertConfig())
    assert len(ev) == 1 and ev[0]["kind"] == "new_open_port"
    assert ev[0]["severity"] == "high" and "RDP" in ev[0]["title"]


def test_drift_reopened_finding_detected():
    fixed = _f("RCE", Severity.CRITICAL, location="/r")
    fixed.remediated_at = NOW                                     # was fixed last time
    prev = build_exposure_snapshot(findings=[fixed],
                                   assets=[_asset("app.example.com")],
                                   ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(findings=[_f("RCE", Severity.CRITICAL, location="/r")],
                                  assets=[_asset("app.example.com")],
                                  ts="2026-01-02T00:00:00+00:00")
    ev = compute_drift(prev, cur, AlertConfig(only_internet_facing=False))
    assert [e["kind"] for e in ev] == ["reopened_finding"]
    assert ev[0]["severity"] == "critical"


def test_drift_cert_expiry_transition_and_renewal_silent():
    # prev: cert healthy (90 days out). cur: cert now inside the 14-day window.
    prev = build_exposure_snapshot(assets=[_asset("app.example.com")],
                                   certs={"app.example.com": NOW + timedelta(days=90)},
                                   ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(assets=[_asset("app.example.com")],
                                  certs={"app.example.com": NOW + timedelta(days=5)},
                                  ts="2026-01-02T00:00:00+00:00")
    ev = compute_drift(prev, cur, AlertConfig(), now=NOW, cert_warn_days=14)
    assert [e["kind"] for e in ev] == ["cert_expiry"] and ev[0]["severity"] == "medium"

    # expired is high severity
    cur2 = build_exposure_snapshot(assets=[_asset("app.example.com")],
                                   certs={"app.example.com": NOW - timedelta(days=1)},
                                   ts="2026-01-03T00:00:00+00:00")
    ev2 = compute_drift(prev, cur2, AlertConfig(), now=NOW)
    assert ev2[0]["kind"] == "cert_expiry" and ev2[0]["severity"] == "high"

    # a renewal (cur further out than prev) must NOT page
    ren = build_exposure_snapshot(assets=[_asset("app.example.com")],
                                  certs={"app.example.com": NOW + timedelta(days=120)},
                                  ts="2026-01-04T00:00:00+00:00")
    assert compute_drift(cur, ren, AlertConfig(), now=NOW, cert_warn_days=14) == []


def test_drift_new_finding_on_new_asset_folds_into_asset_event():
    """A critical on a brand-new host pages once (the new host), not twice."""
    prev = build_exposure_snapshot(assets=[_asset("app.example.com")],
                                   ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(
        findings=[_f("Log4Shell", Severity.CRITICAL, ident="new.example.com", location="/")],
        assets=[_asset("app.example.com"), _asset("new.example.com", kind="subdomain")],
        ts="2026-01-02T00:00:00+00:00")
    ev = compute_drift(prev, cur, AlertConfig(only_internet_facing=False))
    assert len(ev) == 1 and ev[0]["kind"] == "new_subdomain"
    assert ev[0]["severity"] == "critical" and ev[0]["asset"] == "new.example.com"


def test_drift_payload_reuses_exposure_alert_webhook():
    prev = build_exposure_snapshot(assets=[_asset("app.example.com", ports=[443])],
                                   ts="2026-01-01T00:00:00+00:00")
    cur = build_exposure_snapshot(assets=[_asset("app.example.com", ports=[443, 22])],
                                  ts="2026-01-02T00:00:00+00:00")
    ev = compute_drift(prev, cur, AlertConfig())
    cfg = AlertConfig(style="slack", webhook_url="https://hooks.example", enabled=True)
    posted = {}
    def poster(url, headers, body):
        posted.update(url=url, body=body); return 200, "ok"
    res = send_drift_alert(cfg, ev, http_post=poster)
    assert res["ok"] and posted["url"] == "https://hooks.example"
    assert "Corvex-RedOps" in posted["body"]            # reuses the shared payload
    # no webhook configured → no-op, nothing raised
    assert send_drift_alert(AlertConfig(), ev)["ok"] is False
    assert send_drift_alert(cfg, [])["skipped"] == "no drift"


# ======================================================================= (2)
def test_identical_snapshots_no_drift():
    snap = build_exposure_snapshot(
        findings=[_f("XSS", Severity.HIGH, location="/x")],
        assets=[_asset("app.example.com", ports=[443])],
        certs={"app.example.com": NOW + timedelta(days=90)},
        ts="2026-01-01T00:00:00+00:00")
    assert compute_drift(snap, snap, AlertConfig(only_internet_facing=False), now=NOW) == []


def test_first_snapshot_is_baseline():
    cur = build_exposure_snapshot(
        findings=[_f("SQLi", Severity.CRITICAL, location="/s")],
        assets=[_asset("app.example.com", ports=[443])],
        ts="2026-01-01T00:00:00+00:00")
    assert compute_drift(None, cur, AlertConfig()) == []
    assert compute_drift({}, cur, AlertConfig()) == []


# ======================================================================= (3)
def _snap(crit=0, high=0, med=0, low=0, **extra):
    return {"open_by_severity": {"critical": crit, "high": high,
                                 "medium": med, "low": low}, **extra}


def test_posture_score_drops_with_criticals_and_recovers():
    base = posture_score(_snap(high=1))["score"]
    worse = posture_score(_snap(high=1, crit=2))["score"]
    assert worse < base
    # remediating the criticals returns to the earlier score
    assert posture_score(_snap(high=1))["score"] == base
    # a totally clean posture is a perfect 100 / A
    clean = posture_score(_snap())
    assert clean["score"] == 100 and clean["grade"] == "A"


def test_posture_score_end_to_end_via_compute_posture():
    a = compute_posture([_Rec(_eng([_f("XSS", Severity.HIGH, location="/x")]))])
    b = compute_posture([_Rec(_eng([_f("XSS", Severity.HIGH, location="/x"),
                                    _f("RCE", Severity.CRITICAL, location="/r"),
                                    _f("RCE2", Severity.CRITICAL, location="/r2")]))])
    assert b["posture_score"] < a["posture_score"]
    assert b["posture_grade"] >= a["posture_grade"]       # worse posture → later letter (A<B<..<F)


def test_validated_criticals_weigh_more():
    val = compute_posture([_Rec(_eng([_f("RCE", Severity.CRITICAL, location="/r",
                                         status=FindingStatus.VALIDATED)]))])
    det = compute_posture([_Rec(_eng([_f("RCE", Severity.CRITICAL, location="/r")]))])
    assert val["validated_critical"] == 1 and det["validated_critical"] == 0
    assert val["posture_score"] < det["posture_score"]


def test_grade_boundaries():
    assert posture_grade(100) == "A" and posture_grade(90) == "A"
    assert posture_grade(89) == "B" and posture_grade(80) == "B"
    assert posture_grade(79) == "C" and posture_grade(70) == "C"
    assert posture_grade(69) == "D" and posture_grade(60) == "D"
    assert posture_grade(59) == "F" and posture_grade(0) == "F"


# ======================================================================= (4)
def test_posture_score_trend_appends_and_orders():
    snaps = [
        _snap(ts="2026-01-03T00:00:00+00:00"),                       # clean (best)
        _snap(crit=4, high=3, ts="2026-01-01T00:00:00+00:00"),       # worst
        _snap(crit=1, high=1, ts="2026-01-02T00:00:00+00:00"),       # middle
    ]
    tr = posture_score_trend(snaps)
    assert tr["count"] == 3
    tss = [p["ts"] for p in tr["points"]]
    assert tss == sorted(tss)                                        # ordered by time
    assert tr["points"][0]["score"] <= tr["points"][-1]["score"]     # improved over time
    assert tr["first"]["ts"].startswith("2026-01-01")
    assert tr["latest"]["ts"].startswith("2026-01-03")
    assert tr["delta_score"] == tr["latest"]["score"] - tr["first"]["score"]
    assert all("grade" in p for p in tr["points"])


def test_trend_series_carries_grade():
    snaps = [
        {"ts": "2026-01-01T00:00:00+00:00", "open": 2, "open_keys": ["a", "b"],
         "open_by_severity": {"critical": 1, "high": 1}, "exposure_score": 50},
        {"ts": "2026-01-02T00:00:00+00:00", "open": 1, "open_keys": ["b"],
         "open_by_severity": {"critical": 0, "high": 1}, "exposure_score": 20},
    ]
    s = trend_series(snaps)
    assert all("posture_score" in p and "grade" in p for p in s["points"])
    assert s["points"][1]["posture_score"] >= s["points"][0]["posture_score"]


# ======================================================================= API
@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "pentestiq.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    app = create_app(store=store, auth=auth,
                     config=AppConfig(data_dir=str(tmp_path), intel_offline=True))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq",
                                      "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}, store


def test_api_snapshot_returns_drift_and_trends_carry_grade(ctx):
    c, H, store = ctx
    tid = c.get("/me", headers=H).json()["tenant_id"]
    store.create(tid, _eng([_f("SQLi", Severity.CRITICAL, location="/a")]), status="completed")
    r1 = c.post("/analytics/snapshot", headers=H)
    assert r1.status_code == 201
    body = r1.json()
    assert "drift" in body and body["drift"] == []          # first capture = baseline
    assert "posture_grade" in body["snapshot"]

    # one snapshot so far → drift endpoint reports baseline
    d0 = c.get("/analytics/drift", headers=H).json()
    assert d0["baseline"] is True and d0["count"] == 0

    store.create(tid, _eng([_f("XSS", Severity.HIGH, location="/b")]), status="completed")
    c.post("/analytics/snapshot", headers=H)
    d1 = c.get("/analytics/drift", headers=H).json()
    assert d1["baseline"] is False                          # two snapshots → real diff
    tr = c.get("/analytics/trends", headers=H).json()
    assert tr["count"] == 2 and all("grade" in p for p in tr["points"])
