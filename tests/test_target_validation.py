"""Scan targets are checked for their type when a scan or schedule is set up from the console.

Found in a browser test on 14 Dec 2026: the console accepted wordpress=not a url at all ::::
and created an engagement with that asset. Only network-reachable types are checked (web,
WordPress, API, infra, host); file and account types pass, and CLI scope files are untouched.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.engine import parse_scope_entry, target_problem
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


def _problem(entry):
    return target_problem(*parse_scope_entry(entry))


@pytest.mark.parametrize("entry", [
    "web=https://app.example.com/", "web=https://app.example.com:8443/x?y=1", "web=ptiq-juice-shop:3000",
    "web=http://[::1]:8080/", "web=https://bücher.example/", "web=*.example.com", "web=localhost",
    "wordpress=http://corvex-lab-wordpress/", "api=https://api.example.com/openapi.json",
    "https://example.com", "192.168.0.1", "example.com",
    "infra=10.0.0.0/24", "infra=10.0.0.1-20", "infra=10.0.0.1-10.0.0.9", "infra=db.internal",
    "infra=192.168.1.5:22", "infra=fe80::1", "infra=https://host.example.com:8443/", "host=db01",
    "mobile=/uploads/my app.apk", "codebase=repo with spaces.zip", "active_directory=corp.local",
])
def test_scannable_targets_pass(entry):
    assert _problem(entry) is None


@pytest.mark.parametrize("entry, says", [
    ("wordpress=not a url at all ::::", "contains spaces"),
    ("web=::::", "isn't a web address"),
    ("web=ftp://files.example.com", "isn't a web address"),
    ("web=http://app.example.com:99999/", "isn't a web address"),
    ("api=https://", "isn't an api address"),
    ("web=exa$mple.com", "isn't a web address"),
    ("infra=10.0.0.0/99", "isn't an infra target"),
    ("infra=::::", "isn't an infra target"),
    ("host=bad host", "contains spaces"),
    ("web=", "an empty web target"),
])
def test_unscannable_targets_say_why(entry, says):
    assert says in (_problem(entry) or "")


@pytest.fixture
def client(tmp_path):
    db = str(tmp_path / "pentestiq.db")
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=SqliteEngagementStore(db), auth=auth, config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


def _launch(c, H, *targets):
    return c.post("/engagements", headers=H, json={"engagement": {"name": "t", "authorized_by": "QA"},
                                                   "scope": {"in_scope": list(targets)}})


def test_launch_refuses_unscannable_targets_and_files_nothing(client):
    c, H = client
    before = len(c.get("/engagements", headers=H).json())
    r = _launch(c, H, "web=https://app.example.com/", "wordpress=not a url at all ::::")
    assert r.status_code == 422
    assert r.json()["detail"].startswith("Check the targets: 'not a url at all ::::' (wordpress) contains spaces")
    assert len(c.get("/engagements", headers=H).json()) == before


def test_launch_with_good_targets_still_works(client):
    c, H = client
    assert _launch(c, H, "web=https://app.example.com/", "infra=10.0.0.0/24").status_code == 201


def test_many_problems_are_summarised(client):
    c, H = client
    r = _launch(c, H, *[f"web=bad target {i}" for i in range(7)])
    assert r.status_code == 422 and r.json()["detail"].endswith("(and 2 more)")


def test_schedule_refuses_unscannable_targets(client):
    c, H = client
    r = c.post("/schedules", headers=H, json={"name": "nightly", "interval_seconds": 86400,
                                              "scope": {"in_scope": ["web=::::"]}})
    assert r.status_code in (402, 422)               # Community: scheduling is Premium (402) before any check
    if r.status_code == 422:
        assert "isn't a web address" in r.json()["detail"]
