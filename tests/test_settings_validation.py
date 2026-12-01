"""M-6: alert and ticket settings are checked before they are saved.

Baseline (19 Nov): ``PUT /settings/alerts`` saved an ``ftp://`` webhook, style
"carrier-pigeon" and severity "apocalyptic"; ``PUT /settings/tickets`` saved a
Jira endpoint "not a url" and Jira with no project key — all as configured.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.analytics.alerts import AlertConfig
from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore
from pentestiq.workflow.tickets import TicketConfig


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "s.db")
    c = TestClient(create_app(store=SqliteEngagementStore(db),
                              auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                              config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


GOOD_HOOK = "https://hooks.example.test/services/T/B/x"


@pytest.mark.parametrize("change,why", [
    ({"webhook_url": "ftp://hooks.example.test/x"}, "http:// or https://"),
    ({"webhook_url": "not a url"}, "http:// or https://"),
    ({"style": "carrier-pigeon"}, "style must be one of: slack, webhook"),
    ({"min_severity": "apocalyptic"}, "min_severity must be one of: info, low, medium, high, critical"),
])
def test_bad_alert_settings_are_refused(api, change, why):
    c, H = api
    r = c.put("/settings/alerts", headers=H, json={"enabled": True, "webhook_url": GOOD_HOOK, **change})
    assert r.status_code == 422 and why in r.json()["detail"]
    assert c.get("/settings/alerts", headers=H).json()["configured"] is False      # nothing saved


def test_good_alert_settings_save_and_can_be_switched_off(api):
    c, H = api
    r = c.put("/settings/alerts", headers=H, json={"enabled": True, "webhook_url": GOOD_HOOK,
                                                   "style": "webhook", "min_severity": "medium"})
    assert r.status_code == 200 and r.json()["configured"]
    assert c.put("/settings/alerts", headers=H, json={"enabled": False}).status_code == 200


@pytest.mark.parametrize("body,why", [
    ({"system": "jira", "endpoint": "not a url", "project_key": "SEC"}, "endpoint must be an http"),
    ({"system": "jira", "endpoint": "https://jira.example.test/rest/api/2/issue"}, "project_key is required"),
    ({"system": "jira", "endpoint": "https://j/rest/api/2/issue", "project_key": "SEC",
      "base_url": "javascript:alert(1)"}, "base_url must be an http"),
    ({"system": "slack", "endpoint": "ftp://hooks.example.test/x"}, "endpoint must be an http"),
    ({"system": "servicenow", "endpoint": "file:///etc/passwd"}, "endpoint must be an http"),
])
def test_bad_ticket_settings_are_refused(api, body, why):
    c, H = api
    r = c.put("/settings/tickets", headers=H, json=body)
    assert r.status_code == 422 and why in r.json()["detail"]
    assert c.get("/settings/tickets", headers=H).json()["configured"] is False


def test_good_ticket_settings_save_and_an_empty_endpoint_switches_off(api):
    c, H = api
    ok = c.put("/settings/tickets", headers=H, json={"system": "jira", "project_key": "SEC",
                                                    "endpoint": "https://j/rest/api/2/issue"})
    assert ok.status_code == 200 and ok.json()["configured"]
    off = c.put("/settings/tickets", headers=H, json={"system": "jira", "endpoint": ""})
    assert off.status_code == 200 and off.json()["configured"] is False


def test_an_old_invalid_saved_config_still_loads():
    # checked when saving, never when loading: an old bad config can still be opened and fixed
    assert AlertConfig(style="carrier-pigeon").problems()
    assert TicketConfig(system="jira", endpoint="not a url").problems()
