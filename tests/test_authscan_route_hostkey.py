"""P2-9c: the authscan API route threads SSH host-key options through to the scan.

Without this, live API-driven SSH scans refuse every unverified host (safe
default from P2-9b); the route must let the caller pin the host or opt into TOFU.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
from pentestiq.auth.service import AuthService
import pentestiq.authscan as authscan_mod


@pytest.fixture
def client(tmp_path):
    db = str(tmp_path / "t.db")
    auth = AuthService(SqliteAuthStore(db), secret_key="test-secret", session_ttl=3600)
    return TestClient(create_app(store=SqliteEngagementStore(db), auth=auth))


def _owner(client):
    tok = client.post("/auth/login",
                      json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return {"Authorization": "Bearer " + tok}


def test_authscan_route_threads_host_key_options(client, monkeypatch):
    H = _owner(client)
    eid = client.post("/engagements", headers=H, json={
        "engagement": {"name": "hk"},
        "scope": {"in_scope": ["infra=10.0.0.5"]}}).json()["engagement"]["id"]
    cid = client.post("/vault/credentials", headers=H, json={
        "kind": "ssh_password", "name": "root", "username": "root",
        "secret": "lab-test-pw"}).json()["id"]

    captured = {}

    def fake_scan(asset, credential, **kw):
        captured.update(kw)
        return {"target": asset.identifier, "findings": [], "count": 0}
    monkeypatch.setattr(authscan_mod, "run_authenticated_scan", fake_scan)

    r = client.post(f"/engagements/{eid}/authscan", headers=H, json={
        "authorized": True, "credential_id": cid,
        "known_hosts": "/tmp/known_hosts", "pinned_fingerprint": "SHA256:abc",
        "host_key_tofu": True})
    assert r.status_code == 202
    assert captured.get("known_hosts") == "/tmp/known_hosts"
    assert captured.get("pinned_fingerprint") == "SHA256:abc"
    assert captured.get("host_key_tofu") is True


def test_authscan_route_defaults_host_key_options(client, monkeypatch):
    H = _owner(client)
    eid = client.post("/engagements", headers=H, json={
        "engagement": {"name": "hk2"},
        "scope": {"in_scope": ["infra=10.0.0.6"]}}).json()["engagement"]["id"]
    cid = client.post("/vault/credentials", headers=H, json={
        "kind": "ssh_password", "name": "root", "username": "root",
        "secret": "lab-test-pw"}).json()["id"]

    captured = {}
    monkeypatch.setattr(authscan_mod, "run_authenticated_scan",
                        lambda asset, credential, **kw: captured.update(kw) or {"findings": [], "count": 0})
    r = client.post(f"/engagements/{eid}/authscan", headers=H,
                    json={"authorized": True, "credential_id": cid})
    assert r.status_code == 202
    # safe defaults: nothing pinned, TOFU off (the scan refuses unverified hosts)
    assert captured.get("known_hosts") is None
    assert captured.get("pinned_fingerprint") is None
    assert captured.get("host_key_tofu") is False
