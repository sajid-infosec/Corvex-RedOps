"""The API reference is for signed-in users (2 Dec, Sajid's decision).

/openapi.json, /docs and /redoc were reachable without signing in. Now the
description needs a session or an API key; /docs and /redoc are page shells
that load it with the console's session (they hold no API information
themselves); CORVEX_API_DOCS=off removes all three.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


def _client(tmp_path, **cfg):
    db = str(tmp_path / "d.db")
    return TestClient(create_app(store=SqliteEngagementStore(db),
                                 auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                                 config=AppConfig(data_dir=str(tmp_path), **cfg)))


def _session(c):
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return {"Authorization": "Bearer " + tok}


def test_description_needs_a_session_or_an_api_key(tmp_path):
    c = _client(tmp_path)
    assert c.get("/openapi.json").status_code == 401
    assert c.get("/openapi.json", headers={"Authorization": "Bearer nope"}).status_code == 401
    H = _session(c)
    spec = c.get("/openapi.json", headers=H).json()
    assert "/engagements" in spec["paths"]
    assert not {"/docs", "/redoc", "/openapi.json"} & set(spec["paths"])
    key = c.post("/apikeys", headers=H, json={"name": "ci", "role": "viewer"}).json()["api_key"]
    assert c.get("/openapi.json", headers={"X-API-Key": key}).status_code == 200


@pytest.mark.parametrize("page", ["/docs", "/redoc"])
def test_pages_are_shells_that_ask_for_sign_in(tmp_path, page):
    r = _client(tmp_path).get(page)
    assert r.status_code == 200 and "Sign in to the console" in r.text
    assert "/engagements" not in r.text and '"paths"' not in r.text     # no API details in the shell
    assert 'fetch("/openapi.json"' in r.text and r.headers["cache-control"] == "no-store"


def test_setting_removes_the_reference(tmp_path, monkeypatch):
    monkeypatch.setenv("CORVEX_API_DOCS", "off")
    c = _client(tmp_path)
    H = _session(c)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path, headers=H).status_code == 404
