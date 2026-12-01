"""Native SAST engine (corvex_sast) wired into pentestiq.sast: mapping, archives, API, labels."""
from __future__ import annotations

import os
import tempfile
import zipfile

import pytest
from fastapi.testclient import TestClient

from pentestiq.sast import scan_source, SemgrepRunner, native_available
from pentestiq.models import AssetType, Severity
from pentestiq.api.app import create_app
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
from pentestiq.auth.service import AuthService

pytestmark = pytest.mark.skipif(not native_available(), reason="corvex_sast not installed")

VULN_PY = '''
import sqlite3, subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args.get("id")
    con = sqlite3.connect("x.db")
    con.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    con.execute("SELECT * FROM users WHERE id = ?", (uid,))
    subprocess.run("ping -c 1 " + request.args["host"], shell=True)
    return "ok"
'''

VULN_PHP = '''<?php
$id = $_GET['id'];
mysqli_query($conn, "SELECT * FROM u WHERE id = '" . $id . "'");
echo htmlspecialchars($_GET['q']);
'''


def _tree(tmp_path):
    (tmp_path / "app.py").write_text(VULN_PY, encoding="utf-8")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "index.php").write_text(VULN_PHP, encoding="utf-8")
    return tmp_path


def test_native_scan_maps_findings(tmp_path):
    res = scan_source(str(_tree(tmp_path)), subject="svc")
    assert res.available and not res.error
    kinds = {(f.asset.metadata["file"], f.title) for f in res.findings}
    assert ("app.py", "SQL injection") in kinds
    assert ("app.py", "OS command injection") in kinds
    assert ("web/index.php", "SQL injection") in kinds
    sqli = next(f for f in res.findings if f.title == "SQL injection" and f.asset.metadata["file"] == "app.py")
    assert sqli.asset.type is AssetType.CODEBASE and sqli.asset.identifier == "svc"
    assert sqli.category == "A03:2021" and sqli.severity is Severity.HIGH
    assert sqli.source_tools == ["corvex-sast"] and sqli.location == "app.py:10"
    assert any(e.type == "dataflow" for e in sqli.evidence)
    # the parameterized query and the escaped echo are not reported
    assert not any(f.location in ("app.py:11", "web/index.php:4") for f in res.findings)
    assert res.sarif["version"] == "2.1.0" and res.rules_run > 0


def test_native_scan_of_archive(tmp_path):
    zp = tmp_path / "src.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("svc/app.py", VULN_PY)
        z.writestr("../evil.py", "eval(input())")
    res = scan_source(str(zp), subject="src.zip")
    assert res.findings and all(f.asset.metadata["file"].startswith("svc/") for f in res.findings)


def test_unreadable_archive_is_an_error(tmp_path):
    zp = tmp_path / "bad.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("../../x.py", "x")
    res = scan_source(str(zp))
    assert res.error and not res.findings


def test_runner_keeps_the_legacy_path(tmp_path):
    res = scan_source(str(tmp_path), runner=SemgrepRunner(binary="nope-not-here"))
    assert res.available is False


def test_engine_label_is_client_safe():
    from pentestiq.reporting.model import engine_label
    assert engine_label("corvex-sast") != "Automated scanning engine"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    db = str(tmp_path / "pentestiq.db")
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    app = create_app(store=SqliteEngagementStore(db), auth=auth, config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}


def test_api_sast_upload_runs_natively_without_semgrep(client, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")          # no external engine anywhere
    c, H = client
    zp = tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("app.py", VULN_PY)
    with open(zp, "rb") as fh:
        r = c.post("/engagements/upload", headers=H, data={"asset_type": "sast", "name": "svc"},
                   files={"file": ("repo.zip", fh, "application/zip")})
    os.unlink(zp)
    assert r.status_code == 201, r.text
    det = c.get(f"/engagements/{r.json()['id']}", headers=H).json()
    assert det["engagement"]["assets"][0]["metadata"]["tool"] == "corvex-sast"
    titles = {f["title"] for f in det["engagement"]["findings"]}
    assert {"SQL injection", "OS command injection"} <= titles


def test_external_layer_never_uses_registry_rules(tmp_path, monkeypatch):
    """CORVEX_SAST_EXTERNAL=1 without a local rule file must not fall back to registry rules."""
    import pentestiq.sast.native as native
    calls = []
    monkeypatch.setattr(native._legacy, "scan_source", lambda *a, **k: calls.append(k) or None)
    (tmp_path / "app.py").write_text(VULN_PY)
    monkeypatch.setenv("CORVEX_SAST_EXTERNAL", "1")
    monkeypatch.delenv("CORVEX_SEMGREP_CONFIG", raising=False)
    monkeypatch.delenv("PENTESTIQ_SEMGREP_CONFIG", raising=False)
    r = scan_source(str(tmp_path), subject="svc")
    assert r.engine == "corvex-sast" and calls == []
    monkeypatch.setenv("CORVEX_SEMGREP_CONFIG", "auto")              # registry config: refused
    scan_source(str(tmp_path), subject="svc")
    assert calls == []
