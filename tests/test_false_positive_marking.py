"""M-7: marking a finding as a false positive changes the finding (left out of
counts and reports), and confirming it restores it."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.models import Asset, AssetType, Engagement, Finding, Severity
from pentestiq.reporting.stats import compute_stats
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "c.db")
    store = SqliteEngagementStore(db)
    c = TestClient(create_app(store=store,
                              auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                              config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    H = {"Authorization": "Bearer " + tok}
    tenant = c.get("/me", headers=H).json().get("tenant_id")
    a = Asset(type=AssetType.WEB, identifier="https://app.test")
    eng = Engagement(name="fp", findings=[Finding(asset=a, title="Noise", severity=Severity.HIGH, location="/x"),
                                          Finding(asset=a, title="Real", severity=Severity.HIGH, location="/y")])
    rec = store.create(tenant, eng)
    return c, H, rec.id, eng.findings[0].id


def _eng(c, H, eid):
    d = c.get(f"/engagements/{eid}", headers=H).json()
    return Engagement(**d["engagement"])


def test_false_positive_is_applied_and_reversible(api):
    c, H, eid, fid = api
    r = c.post(f"/engagements/{eid}/findings/{fid}/feedback", headers=H, json={"label": "false_positive"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    eng = _eng(c, H, eid)
    assert {f.title: f.status.value for f in eng.findings}["Noise"] == "false_positive"
    st = compute_stats(eng)
    assert st["false_positives"] == 1 and st["active"] == 1         # left out of the counts
    assert st["by_severity"]["high"] == 1

    r = c.post(f"/engagements/{eid}/findings/{fid}/feedback", headers=H, json={"label": "confirmed"})
    assert r.json()["status"] == "detected"
    assert {f.title: f.status.value for f in _eng(c, H, eid).findings}["Noise"] == "detected"


def test_confirming_a_live_finding_keeps_its_status_and_bad_labels_change_nothing(api):
    c, H, eid, fid = api
    assert c.post(f"/engagements/{eid}/findings/{fid}/feedback", headers=H,
                  json={"label": "confirmed"}).json()["status"] == "detected"
    assert c.post(f"/engagements/{eid}/findings/{fid}/feedback", headers=H,
                  json={"label": "nonsense"}).status_code == 422
    assert all(f.status.value == "detected" for f in _eng(c, H, eid).findings)
