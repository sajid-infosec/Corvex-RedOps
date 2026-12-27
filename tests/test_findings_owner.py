"""Console backend follow-up: the /findings row carries a real owner (resolved
from the remediation project that holds the finding) + last_seen, so the console
remediation board can group by owner instead of always showing "Unassigned"."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.models import (Finding, Asset, AssetType, Severity, FindingStatus,
                              Engagement, Scope)
from pentestiq.api.app import create_app
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
from pentestiq.auth.service import AuthService


@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "pentestiq.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    app = create_app(store=store, auth=auth, config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq",
                                      "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}, store


def _f(title):
    f = Finding(asset=Asset(type=AssetType.WEB, identifier="https://x"), title=title,
                category="A03:2021", severity=Severity.HIGH, location="/" + title)
    f.status = FindingStatus.DETECTED
    return f


def _rows(c, H):
    return {r["title"]: r for r in c.get("/findings", headers=H).json()["findings"]}


def test_owner_resolved_from_project_and_last_seen_exposed(ctx):
    c, H, store = ctx
    tid = c.get("/me", headers=H).json()["tenant_id"]
    owned, orphan = _f("SQLi"), _f("XSS")
    eng = Engagement(name="web", scope=Scope(name="s"))
    eng.add_findings([owned, orphan])
    rec = store.create(tid, eng, status="completed")

    # a remediation project with an owner holds only the first finding
    r = c.post("/projects", headers=H, json={
        "name": "Sprint", "owner": "blue-team",
        "items": [{"engagement_id": rec.id, "finding_id": owned.id}]})
    assert r.status_code == 201

    rows = _rows(c, H)
    assert rows["SQLi"]["owner"] == "blue-team"     # resolved from the project
    assert rows["XSS"]["owner"] is None             # not in any project -> "Unassigned" in UI
    assert rows["SQLi"]["last_seen"]                # last_seen now exposed on the row


def test_no_projects_means_no_owner(ctx):
    c, H, store = ctx
    tid = c.get("/me", headers=H).json()["tenant_id"]
    f = _f("SSRF")
    eng = Engagement(name="web", scope=Scope(name="s"))
    eng.add_findings([f])
    store.create(tid, eng, status="completed")
    rows = _rows(c, H)
    assert rows["SSRF"]["owner"] is None            # graceful: no project -> no owner


def test_project_without_owner_leaves_finding_unassigned(ctx):
    c, H, store = ctx
    tid = c.get("/me", headers=H).json()["tenant_id"]
    f = _f("IDOR")
    eng = Engagement(name="web", scope=Scope(name="s"))
    eng.add_findings([f])
    rec = store.create(tid, eng, status="completed")
    c.post("/projects", headers=H, json={                 # project, but no owner set
        "name": "Backlog", "items": [{"engagement_id": rec.id, "finding_id": f.id}]})
    assert _rows(c, H)["IDOR"]["owner"] is None
