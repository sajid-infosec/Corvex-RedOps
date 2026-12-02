"""A web scan's results can be saved, and a result that can't be saved never leaves a scan "running".

Found in the live run (headless browser -> capture -> active scan): the soft-404 helper cached
its probe object in ``ctx.extra``, which ``build_context`` binds to the asset's own metadata,
so every web scan that reached the exposed-file probe failed to save. Saving it as failed then
failed the same way, and the engagement stayed "running".
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.engine import build_context
from pentestiq.checks.soft404 import for_context
from pentestiq.checks.web_passive import InfoDisclosureCheck
from pentestiq.config import AppConfig
from pentestiq.models import Asset, AssetType, Engagement, Scope
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


class Site(HttpClient):
    """Serves the same page for every path (a single-page app)."""

    def request(self, method, url, headers=None, data=None):
        return Response(status=200, headers={"Content-Type": "text/html"},
                        text="<html><body><div id=root></div></body></html>", elapsed_ms=1, url=url)


def _asset():
    return Asset(type=AssetType.WEB, identifier="http://app.test",
                 metadata={"params": {"/search": ["q"]}})


def test_probe_cache_stays_off_the_asset():
    asset = _asset()
    ctx = build_context(asset, http=Site())
    InfoDisclosureCheck().run(ctx)               # runs the exposed-file probe
    for_context(ctx, headers={"X-Test": "1"})    # a second cached probe, with headers
    assert asset.metadata == {"params": {"/search": ["q"]}}
    eng = Engagement(name="t", assets=[asset], scope=Scope(in_scope=["http://app.test"]))
    json.loads(eng.model_dump_json())            # saves: no live objects in the engagement


class Page(HttpClient):
    def request(self, method, url, headers=None, data=None):
        return Response(status=200, headers={"Content-Type": "text/html"},
                        text="<html><head><title>x</title></head><body>host 10.0.0.5</body></html>",
                        elapsed_ms=1, url=url)


def _passive_titles(asset):
    from pentestiq.checks import web_passive as W
    ctx = build_context(asset, http=Page())
    out = []
    for c in (W.CspAnalyzerCheck(), W.InfoDisclosureCheck(), W.CookieAuditCheck()):
        out += [f.title for f in c.run(ctx)]          # a crash here was a lost check
    return sorted(out)


def test_a_saved_engagement_scans_the_same_way_again():
    asset = _asset()
    first = _passive_titles(asset)
    eng = Engagement(name="t", assets=[asset], scope=Scope(in_scope=["http://app.test"]))
    again = Engagement.model_validate_json(eng.model_dump_json())
    assert "_base_resp" not in again.assets[0].metadata
    assert _passive_titles(again.assets[0]) == first and first


def test_base_page_saved_by_an_older_run_is_dropped():
    asset = _asset()
    asset.metadata["_base_resp"] = {"status": 200, "headers": {}, "text": "old page", "elapsed_ms": 1,
                                    "url": "http://app.test"}
    assert _passive_titles(asset)                        # no crash on the stale dict
    assert "_base_resp" not in asset.metadata


def test_probe_is_still_shared_within_one_context():
    ctx = build_context(_asset(), http=Site())
    assert for_context(ctx) is for_context(ctx)
    assert for_context(ctx, headers={"A": "1"}) is not for_context(ctx)


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "c.db")
    app = create_app(store=SqliteEngagementStore(db),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                     config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


def test_unsaveable_result_ends_as_failed_with_a_reason(api, monkeypatch):
    from pentestiq.engine import Engine
    c, H = api
    eid = c.post("/engagements", headers=H, json={"engagement": {"name": "s"},
                                                  "scope": {"in_scope": ["http://app.test"]}}).json()["id"]

    def poisoned(self, engagement, control=None, persist=None):
        # what the old soft-404 cache did: a live object inside the engagement
        for a in engagement.assets:
            a.metadata[("_soft404", ())] = object()
        if not engagement.assets:
            engagement.assets.append(Asset(type=AssetType.WEB, identifier="http://app.test",
                                           metadata={("_soft404", ()): object()}))
        return engagement
    monkeypatch.setattr(Engine, "execute", poisoned)
    assert c.post(f"/engagements/{eid}/run", headers=H).status_code == 202
    d = c.get(f"/engagements/{eid}", headers=H).json()
    assert d["status"] == "failed"                       # was stuck at "running"
    assert d["engagement"]["run_error"] and "could not be saved" in d["engagement"]["run_error"]

    # a clean run afterwards completes normally
    monkeypatch.setattr(Engine, "execute", lambda self, engagement, control=None, persist=None: engagement)
    assert c.post(f"/engagements/{eid}/run", headers=H).status_code == 202
    d = c.get(f"/engagements/{eid}", headers=H).json()
    assert d["status"] == "completed" and d["engagement"]["run_error"] is None
