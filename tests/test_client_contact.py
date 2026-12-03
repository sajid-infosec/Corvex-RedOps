"""Client contact per engagement (3 Dec 2026, the last pattern from the console mock-up).

Each engagement can name the person at the client who receives the findings: a name, an optional
role and an optional email. It is shown on the engagement page, where it can be added, edited or
removed, and on every finding page of that engagement. It is stored apart from the engagement
record, so a scan that is running can't overwrite it.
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


def test_store_keeps_one_contact_per_engagement_and_drops_it_with_the_engagement(tmp_path):
    store = SqliteEngagementStore(str(tmp_path / "s.db"))
    eng = Engagement(name="Acme", scope=Scope(name="acme"))
    store.create("t1", eng)
    assert store.get_contact("t1", eng.id) is None
    c = store.set_contact("t1", eng.id, {"name": "Rina Das", "role": "Head of IT", "email": "rina@acme.example"}, "ana")
    assert c["name"] == "Rina Das" and c["by"] == "ana" and c["at"]
    assert store.get_contact("t1", eng.id)["email"] == "rina@acme.example"
    assert store.get_contact("t2", eng.id) is None
    store.set_contact("t1", eng.id, {"name": "Rina Das", "role": None, "email": None}, "ben")
    assert store.get_contact("t1", eng.id)["role"] is None
    assert store.set_contact("t1", eng.id, None, "ana") is None
    assert store.get_contact("t1", eng.id) is None
    store.set_contact("t1", eng.id, {"name": "X", "role": None, "email": None}, "ana")
    assert store.delete("t1", eng.id)
    assert store.get_contact("t1", eng.id) is None


@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=store, auth=auth,
                              config=AppConfig(data_dir=str(tmp_path), intel_offline=True)))
    r = c.post("/auth/register", json={"tenant_name": "ana", "username": "ana", "password": "starting-pass-1"})
    h, tid = {"Authorization": "Bearer " + r.json()["token"]}, r.json()["tenant_id"]
    f = Finding(asset=Asset(type=AssetType.WEB, identifier="shop.acme.example"), title="SQL injection",
                severity=Severity.HIGH)
    eng = Engagement(name="Acme", scope=Scope(name="acme"))
    eng.add_findings([f])
    store.create(tid, eng, status="completed")
    return c, auth, h, tid, eng.id, f.id


def test_contact_can_be_set_read_and_removed(ctx):
    c, _, h, _, eid, fid = ctx
    assert c.get(f"/engagements/{eid}/contact", headers=h).json() == {"contact": None}
    r = c.put(f"/engagements/{eid}/contact", headers=h,
              json={"name": "  Rina Das ", "role": "Head of IT", "email": "rina@acme.example"})
    assert r.status_code == 200, r.text
    got = r.json()["contact"]
    assert got["name"] == "Rina Das" and got["role"] == "Head of IT" and got["by"] == "ana"
    assert c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()["contact"]["name"] == "Rina Das"
    assert c.put(f"/engagements/{eid}/contact", headers=h, json={"name": "Rina Das", "role": "", "email": ""}).json()["contact"]["role"] is None
    assert c.delete(f"/engagements/{eid}/contact", headers=h).status_code == 204
    assert c.get(f"/engagements/{eid}/contact", headers=h).json() == {"contact": None}
    assert c.get(f"/engagements/{eid}/findings/{fid}", headers=h).json()["contact"] is None


@pytest.mark.parametrize("body", [{"name": ""}, {"name": "   "}, {"name": "x" * 121},
                                  {"name": "Rina", "email": "not-an-email"}, {"name": "Rina", "role": "r" * 121}, {}])
def test_bad_contacts_are_refused(ctx, body):
    c, _, h, _, eid, _ = ctx
    assert c.put(f"/engagements/{eid}/contact", headers=h, json=body).status_code == 422
    assert c.get(f"/engagements/{eid}/contact", headers=h).json() == {"contact": None}


def test_unknown_engagement_is_404_and_viewers_can_only_read(ctx):
    c, auth, h, tid, eid, _ = ctx
    assert c.put("/engagements/nope/contact", headers=h, json={"name": "Rina"}).status_code == 404
    assert c.get("/engagements/nope/contact", headers=h).status_code == 404
    c.put(f"/engagements/{eid}/contact", headers=h, json={"name": "Rina Das"})
    auth.create_member(tid, "viewer1", "viewer-pass-123", role=Role.VIEWER)
    v = {"Authorization": "Bearer " + c.post("/auth/login", json={"username": "viewer1", "password": "viewer-pass-123"}).json()["token"]}
    assert c.get(f"/engagements/{eid}/contact", headers=v).json()["contact"]["name"] == "Rina Das"
    assert c.put(f"/engagements/{eid}/contact", headers=v, json={"name": "Someone else"}).status_code == 403
    assert c.delete(f"/engagements/{eid}/contact", headers=v).status_code == 403


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_console_shows_the_contact_on_finding_and_engagement_pages():
    side = HTML.split('<aside class="fd-side">', 1)[1].split("</aside>", 1)[0]
    assert '<h3 style="margin:0 0 10px">Client contact</h3><div id="fd_contact"></div>' in side
    assert 'id="dcontact"' in SCRIPT
    html = _function("contactHtml")
    assert "initials(" in html and "mailto:" in html and "No client contact yet" in html
    assert '"PUT"' in _function("saveContact") and '"DELETE"' in _function("removeContact")
    assert "loadContact(" in SCRIPT.split("function renderDetail(", 1)[1].split("\n}\n", 1)[0]
    assert "d.contact" in _function("paintFinding") or "d.contact" in SCRIPT.split("function paintFinding(", 1)[1].split("\nasync function fdNotFinding", 1)[0]
