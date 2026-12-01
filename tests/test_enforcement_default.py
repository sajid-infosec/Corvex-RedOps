"""M-1: scope enforcement defaults to "block" — new engagements, the configured
default (default_enforcement), and the imports that lead to scanning. A scope
that names its own enforcement keeps it, and saved engagements keep theirs."""
from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.engine import Engine, build_scope_and_assets, load_scope
from pentestiq.models import Engagement, Enforcement, Scope
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


def test_scope_and_builder_default_to_block():
    assert Scope().enforcement is Enforcement.BLOCK
    scope, _ = build_scope_and_assets({"scope": {"in_scope": ["https://app.test"]}})
    assert scope.enforcement is Enforcement.BLOCK


def test_a_scope_that_names_its_enforcement_keeps_it():
    for mode in ("off", "warn", "block"):
        scope, _ = build_scope_and_assets({"enforcement": mode, "scope": {"in_scope": ["a.test"]}})
        assert scope.enforcement.value == mode


def test_configured_default_is_used_and_bad_values_mean_block(tmp_path):
    raw = {"scope": {"in_scope": ["https://app.test"]}}
    assert Engine(AppConfig(data_dir=str(tmp_path), default_enforcement="warn")) \
        .build_from_dict(raw).scope.enforcement is Enforcement.WARN
    assert Engine(AppConfig(data_dir=str(tmp_path))).build_from_dict(raw).scope.enforcement \
        is Enforcement.BLOCK
    assert Engine(AppConfig(data_dir=str(tmp_path), default_enforcement="strict")) \
        .build_from_dict(raw).scope.enforcement is Enforcement.BLOCK


def test_scope_file_without_enforcement_is_block(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text("engagement: {name: t}\nscope:\n  in_scope: [web=https://app.test]\n", encoding="utf-8")
    assert load_scope(p)[0].enforcement is Enforcement.BLOCK


def test_saved_engagements_keep_their_enforcement(tmp_path):
    store = SqliteEngagementStore(str(tmp_path / "e.db"))
    rec = store.create("t1", Engagement(name="old", scope=Scope(enforcement=Enforcement.WARN)))
    assert store.get("t1", rec.id).engagement.scope.enforcement is Enforcement.WARN


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "c.db")
    c = TestClient(create_app(store=SqliteEngagementStore(db),
                              auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                              config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


def _scope_of(c, H, eid):
    d = c.get(f"/engagements/{eid}", headers=H).json()
    return d.get("engagement", d)["scope"]


def test_proxy_history_import_is_block_and_lists_its_hosts(api):
    c, H = api
    req = base64.b64encode(b"GET /api/items?id=1 HTTP/1.1\r\nHost: app.target.test\r\n\r\n").decode()
    xml = ("<?xml version='1.0'?><items><item><host>app.target.test</host><protocol>https</protocol>"
           "<method>GET</method><path><![CDATA[/api/items?id=1]]></path>"
           f'<request base64="true">{req}</request></item></items>').encode()
    r = c.post("/engagements/upload", headers=H, files={"file": ("history.xml", xml, "text/xml")},
               data={"asset_type": "burp", "scope_hosts": "app.target.test, api.target.test"})
    assert r.status_code == 201, r.text
    sc = _scope_of(c, H, r.json()["id"])
    assert sc["enforcement"] == "block"
    assert "api.target.test" in sc["in_scope"]


def test_findings_import_is_block(api):
    c, H = api
    zap = json.dumps({"@programName": "x", "site": [{"@name": "https://shop.example.com", "alerts": [
        {"alert": "SQL Injection", "riskcode": "3", "desc": "x", "solution": "x", "cweid": "89",
         "instances": [{"uri": "https://shop.example.com/i?id=1", "param": "id"}]}]}]}).encode()
    r = c.post("/engagements/ingest", headers=H, files={"file": ("scan.json", zap, "application/json")})
    assert r.status_code == 201, r.text
    assert _scope_of(c, H, r.json()["engagement_id"])["enforcement"] == "block"


def test_new_engagement_without_enforcement_is_block(api):
    c, H = api
    eid = c.post("/engagements", headers=H, json={"engagement": {"name": "n"},
                                                  "scope": {"in_scope": ["web=https://app.test"]}}).json()["id"]
    assert _scope_of(c, H, eid)["enforcement"] == "block"
