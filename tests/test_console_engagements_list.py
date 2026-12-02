"""Console review, Engagements page (3 Dec 2026).

The Engagements page was a bare table: the target column showed a dash for engagements whose
assets had not been recorded, there was no severity or proof information, and on phones the
table was cut off. It is now a list with a sentence title, status filters, search, and for each
engagement its target, status, severity spread, open and proven counts and last update. The
separate "Dashboard" menu item, which only reopened the same engagement page, is gone: opening
an engagement highlights Engagements in the menu.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.models import Asset, Engagement, Finding, Scope, Severity
from pentestiq.models.enums import AssetType
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


@pytest.fixture
def client(tmp_path):
    db = str(tmp_path / "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=store, auth=auth,
                              config=AppConfig(data_dir=str(tmp_path), intel_offline=True)))
    r = c.post("/auth/register", json={"tenant_name": "ana", "username": "ana", "password": "starting-pass-1"})
    h, tid = {"Authorization": "Bearer " + r.json()["token"]}, r.json()["tenant_id"]
    return c, store, h, tid


def _row(c, h, name):
    return next(x for x in c.get("/engagements", headers=h).json() if x["name"] == name)


def test_target_falls_back_to_scope_then_findings(client):
    c, store, h, tid = client
    scoped = Engagement(name="Scoped", scope=Scope(name="s", in_scope=["https://shop.acme.example", "api.acme.example"]))
    store.create(tid, scoped)
    found = Engagement(name="From findings", scope=Scope(name="f"))
    found.add_findings([Finding(asset=Asset(type=AssetType.API, identifier="api.halden.example"),
                                title="x", severity=Severity.LOW)])
    store.create(tid, found, status="completed")
    store.create(tid, Engagement(name="Empty", scope=Scope(name="e")))

    r = _row(c, h, "Scoped")
    assert r["target"] == "https://shop.acme.example" and r["target_count"] == 2
    r = _row(c, h, "From findings")
    assert r["target"] == "api.halden.example" and r["asset_type"] == "api" and r["target_count"] == 1
    r = _row(c, h, "Empty")
    assert r["target"] is None and r["target_count"] == 0


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_engagements_page_is_a_list_with_title_filters_and_search():
    page = HTML.split('<section class="view" id="v-engagements">', 1)[1].split("</section>", 1)[0]
    assert '<h2 id="el_title">' in page and 'id="el_list"' in page
    assert 'id="el_q" type="search"' in page and 'id="el_chips"' in page
    assert "<table" not in page
    load = _function("loadList")
    assert 'api("/engagements")' in load and 'api("/findings")' in load
    paint = _function("paintEngList")
    for part in ("sevBar(", "akind(", "openEng(", "delEng(", "target_count", "proven", "Not scanned yet"):
        assert part in paint, part


def test_dashboard_menu_item_is_gone_and_engagements_stays_highlighted():
    nav = HTML.split('<nav class="nav" id="nav">', 1)[1].split("</nav>", 1)[0]
    assert 'data-view="dashboard"' not in nav
    show = _function("showView")
    assert '(v==="dashboard"&&a.dataset.view==="engagements")' in show
    assert re.search(r'VTITLE=\{[^}]*dashboard:"Engagement"', SCRIPT)
