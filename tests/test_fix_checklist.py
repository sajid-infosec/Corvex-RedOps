"""Fix steps you can tick off (overnight queue item 8, 2 Dec 2026).

The finding page lists the fix as numbered steps. Now each step is a checkbox, and what has been
ticked is saved on the server per finding, so the whole team sees the same progress and it
survives a reload. Viewers can read the progress but not change it.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.models import Role
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.models import Asset, Engagement, Finding, Scope, Severity
from pentestiq.models.enums import AssetType
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]

STEPS = "Use parameterised queries for the product lookup.\n- Reject non-numeric ids.\n\n* Add a WAF rule as a stopgap."


def test_store_keeps_progress_per_finding_and_forgets_it_with_the_engagement(tmp_path):
    store = SqliteEngagementStore(str(tmp_path / "s.db"))
    eng = Engagement(name="Acme", scope=Scope(name="acme"))
    store.create("t1", eng)
    assert store.get_fix_progress("t1", eng.id, "f1") is None
    p = store.set_fix_progress("t1", eng.id, "f1", [2, 0, 2], "ana")
    assert p["done"] == [0, 2] and p["by"] == "ana" and p["at"]
    assert store.get_fix_progress("t1", eng.id, "f1")["done"] == [0, 2]
    assert store.get_fix_progress("t2", eng.id, "f1") is None          # other workspace
    assert store.get_fix_progress("t1", eng.id, "f2") is None          # other finding
    store.set_fix_progress("t1", eng.id, "f1", [], "ben")
    assert store.get_fix_progress("t1", eng.id, "f1")["done"] == []
    store.set_fix_progress("t1", eng.id, "f1", [1], "ana")
    assert store.delete("t1", eng.id)
    assert store.get_fix_progress("t1", eng.id, "f1") is None


@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=store, auth=auth,
                              config=AppConfig(data_dir=str(tmp_path), intel_offline=True)))
    r = c.post("/auth/register", json={"tenant_name": "ana", "username": "ana", "password": "starting-pass-1"})
    assert r.status_code == 201, r.text
    h, tid = {"Authorization": "Bearer " + r.json()["token"]}, r.json()["tenant_id"]
    f = Finding(asset=Asset(type=AssetType.WEB, identifier="shop.acme.example"), title="SQL injection",
                severity=Severity.CRITICAL, remediation=STEPS)
    bare = Finding(asset=Asset(type=AssetType.WEB, identifier="shop.acme.example"), title="No guidance",
                   severity=Severity.LOW)
    eng = Engagement(name="Acme", scope=Scope(name="acme"))
    eng.add_findings([f, bare])
    store.create(tid, eng, status="completed")
    return c, auth, h, tid, eng.id, f.id, bare.id


def test_ticked_steps_are_saved_and_come_back_with_the_finding(ctx):
    c, _, h, _, eid, fid, _ = ctx
    d = c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()
    assert len(d["fix_steps"]) == 3 and d["fix_done"] == [] and d["fix_updated"] is None
    r = c.put(f"/engagements/{eid}/findings/{fid}/fix-steps", headers=h, json={"done": [2, 0]})
    assert r.status_code == 200, r.text
    assert r.json()["fix_done"] == [0, 2] and r.json()["of"] == 3
    d = c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()
    assert d["fix_done"] == [0, 2] and d["fix_updated"]["by"] == "ana" and d["fix_updated"]["at"]


@pytest.mark.parametrize("bad", [[3], [-1], [0, 9], ["x"], None])
def test_only_real_step_numbers_are_accepted(ctx, bad):
    c, _, h, _, eid, fid, bare = ctx
    assert c.put(f"/engagements/{eid}/findings/{fid}/fix-steps", headers=h, json={"done": bad}).status_code == 422
    assert c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()["fix_done"] == []
    # a finding with no fix guidance has no steps to tick
    assert c.put(f"/engagements/{eid}/findings/{bare}/fix-steps", headers=h, json={"done": [0]}).status_code == 422


def test_unknown_engagement_or_finding_is_404(ctx):
    c, _, h, _, eid, _, _ = ctx
    assert c.put(f"/engagements/{eid}/findings/nope/fix-steps", headers=h, json={"done": []}).status_code == 404
    assert c.put("/engagements/nope/findings/nope/fix-steps", headers=h, json={"done": []}).status_code == 404


def test_viewers_can_read_progress_but_not_change_it_and_api_keys_can(ctx):
    c, auth, h, tid, eid, fid, _ = ctx
    c.put(f"/engagements/{eid}/findings/{fid}/fix-steps", headers=h, json={"done": [1]})
    auth.create_member(tid, "viewer1", "viewer-pass-123", role=Role.VIEWER)
    tok = c.post("/auth/login", json={"username": "viewer1", "password": "viewer-pass-123"}).json()["token"]
    v = {"Authorization": "Bearer " + tok}
    assert c.get(f"/engagements/{eid}/findings/{fid}", headers=v).json()["fix_done"] == [1]
    assert c.put(f"/engagements/{eid}/findings/{fid}/fix-steps", headers=v, json={"done": [0]}).status_code == 403
    key, _ = auth.create_api_key(tid, "ci", Role.MEMBER)
    r = c.put(f"/engagements/{eid}/findings/{fid}/fix-steps", headers={"X-API-Key": key}, json={"done": [0, 1]})
    assert r.status_code == 200 and r.json()["fix_done"] == [0, 1]
    assert c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()["fix_updated"]["by"] == "API key ci"


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_finding_page_shows_steps_as_checkboxes_with_progress():
    assert 'class="fix-steps fix-check"' in SCRIPT
    assert 'type="checkbox"' in SCRIPT and "fixTick(" in SCRIPT
    assert "of ${steps.length} done" in SCRIPT
    tick = _function("fixTick")
    assert '/fix-steps"' in tick and '"PUT"' in tick
    assert 'ROLE==="viewer"' in SCRIPT.split("const steps=d.fix_steps||[];", 1)[1].split("}else{", 1)[0]
