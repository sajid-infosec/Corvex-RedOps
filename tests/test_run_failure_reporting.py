"""M-4: a failed scan keeps its reason, and a broken audit trail doesn't abort a scan."""
from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.core.audit import AuditLogger
from pentestiq.core.registry import ModuleRegistry
from pentestiq.core.workflow import WorkflowRunner
from pentestiq.models import Asset, AssetType, Engagement, Enforcement, Scope
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


def _blocked_dir(tmp_path):
    # a file where the data folder should be: nothing under it can be created
    f = tmp_path / "not-a-dir"
    f.write_text("x", encoding="utf-8")
    return f


def test_audit_write_failure_is_counted_not_raised(tmp_path):
    a = AuditLogger(_blocked_dir(tmp_path), "e1")
    a.log("engagement_start", target="x")          # must not raise
    a.log("phase:assess", target="x")
    assert a.failed >= 2 and a.error and "Error" in a.error


def test_scan_runs_on_and_reports_a_broken_audit_trail(tmp_path):
    cfg = AppConfig(data_dir=str(_blocked_dir(tmp_path)))
    eng = Engagement(name="t", scope=Scope(in_scope=["10.9.9.9"], enforcement=Enforcement.BLOCK),
                     assets=[Asset(type=AssetType.INFRA, identifier="10.9.9.9")])
    out = WorkflowRunner(cfg, logging.getLogger("t"), ModuleRegistry()).run(eng)
    assert any("audit trail could not be written" in n for n in out.run_notes)


def test_run_notes_are_fresh_each_run(tmp_path):
    eng = Engagement(name="t", run_notes=["old note"],
                     assets=[Asset(type=AssetType.INFRA, identifier="10.9.9.9")],
                     scope=Scope(in_scope=["10.9.9.9"]))
    out = WorkflowRunner(AppConfig(data_dir=str(tmp_path)), logging.getLogger("t"),
                         ModuleRegistry()).run(eng)
    assert out.run_notes == []


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "c.db")
    app = create_app(store=SqliteEngagementStore(db),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                     config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


def test_failed_run_keeps_its_reason_and_a_good_run_clears_it(api, monkeypatch):
    from pentestiq.engine import Engine
    c, H = api
    eid = c.post("/engagements", headers=H, json={"engagement": {"name": "f"},
                                                  "scope": {"in_scope": ["10.9.9.9"]}}).json()["id"]

    def boom(self, engagement, control=None, persist=None):
        raise RuntimeError("the scanner could not start:\n  port 8834 is busy")
    monkeypatch.setattr(Engine, "execute", boom)
    assert c.post(f"/engagements/{eid}/run", headers=H).status_code == 202
    d = c.get(f"/engagements/{eid}", headers=H).json()
    assert d["status"] == "failed"
    assert d["engagement"]["run_error"] == "RuntimeError: the scanner could not start: port 8834 is busy"

    monkeypatch.setattr(Engine, "execute", lambda self, engagement, control=None, persist=None: engagement)
    assert c.post(f"/engagements/{eid}/run", headers=H).status_code == 202
    d = c.get(f"/engagements/{eid}", headers=H).json()
    assert d["status"] == "completed" and d["engagement"]["run_error"] is None


def test_failure_reason_is_one_bounded_line():
    from pentestiq.api.app import _failure_reason
    r = _failure_reason(ValueError("a\nb " + "x" * 2000))
    assert "\n" not in r and len(r) <= 500 and r.startswith("ValueError: a b ")
    assert _failure_reason(KeyError()) == "KeyError: no details"
