"""M-3: the proxy-history import reads HAR files and never answers HTTP 500.

Baseline (19 Nov): uploading a HAR file as proxy history crashed the request
with HTTP 500 (an unhandled XML parse error) and dropped the connection. HAR is
now a supported format; anything else gets 422 saying what is expected.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.api.burp_ingest import build_burp_metadata
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "c.db")
    c = TestClient(create_app(store=SqliteEngagementStore(db),
                              auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                              config=AppConfig(data_dir=str(tmp_path))), raise_server_exceptions=False)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}, tmp_path


def _upload(c, H, name, data, **form):
    return c.post("/engagements/upload", headers=H, files={"file": (name, data, "application/octet-stream")},
                  data={"asset_type": "burp", **form})


def test_har_metadata_matches_what_the_xml_import_gives():
    base, meta = build_burp_metadata(str(FIX / "deepscan_sample.har"))
    assert base == "https://app.target.test" and meta["source"] == "har"
    assert meta["params"]["/search"] == ["q"]
    assert meta["params"]["/api/login"] == ["password", "username"]
    assert "/api/user/profile" in meta["data_endpoints"]
    assert meta["identities"][0]["headers"]["Authorization"].startswith("Bearer ")


def test_har_upload_creates_an_engagement(api):
    c, H, _ = api
    r = _upload(c, H, "capture.har", (FIX / "deepscan_sample.har").read_bytes())
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    eng = c.get(f"/engagements/{eid}", headers=H).json()
    asset = eng.get("engagement", eng)["assets"][0]
    assert asset["identifier"] == "https://app.target.test"
    assert asset["metadata"]["params"]["/search"] == ["q"]


@pytest.mark.parametrize("name,data,why", [
    ("notes.txt", b"just some text", "neither XML nor JSON"),
    ("data.json", json.dumps({"items": []}).encode(), "not a HAR export"),
    ("history.xml", b"<items><item><host>a</host></items>", "XML could not be read"),
    ("empty.har", json.dumps({"log": {"entries": []}}).encode(), "No requests were found"),
])
def test_other_files_get_422_saying_what_is_expected(api, name, data, why):
    c, H, tmp = api
    r = _upload(c, H, name, data)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert why in detail and "HAR" in detail and "Save items" in detail
    # the rejected upload is not left behind
    assert not [p for p in (tmp / "uploads").rglob("*") if p.is_file()]


def test_xml_history_still_imports(api):
    c, H, _ = api
    req = base64.b64encode(b"GET /api/items?id=1 HTTP/1.1\r\nHost: app.target.test\r\n\r\n").decode()
    xml = ("<?xml version='1.0'?><items><item><host>app.target.test</host><protocol>https</protocol>"
           f'<method>GET</method><path>/api/items?id=1</path><request base64="true">{req}</request>'
           "</item></items>").encode()
    r = _upload(c, H, "history.xml", xml)
    assert r.status_code == 201, r.text
