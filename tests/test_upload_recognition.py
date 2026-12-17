"""N3 (17 Dec live re-test): a file that isn't its scan type is refused, not scanned.

Baseline: a Cisco config uploaded as an API spec was accepted; the engine sent its
checks and the template engine to the file path for ~70 s and the engagement
finished "completed, 0 findings" with no note. A text file uploaded as a mobile app
was accepted the same way.
"""
from __future__ import annotations

import io
import json
import logging
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.core.module_base import ModuleContext
from pentestiq.integrations import recognize
from pentestiq.integrations.recognize import asset_file_problem, display_name, file_problem
from pentestiq.integrations.textio import decode_text, looks_binary
from pentestiq.models import Asset, AssetType as T, Engagement, Scope
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

FIX = Path(__file__).parent / "fixtures"
LOG = logging.getLogger("t")
IOS = "hostname r1\n!\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\nline vty 0 4\n transport input telnet\n"
SPEC = json.dumps({"openapi": "3.0.0", "paths": {"/u": {"get": {}}}})


def _zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _write(tmp_path, name, data) -> str:
    p = tmp_path / name
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(p)


def test_text_is_read_in_the_encoding_it_was_written_in():
    for enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-8"):
        assert decode_text(SPEC.encode(enc)) == SPEC, enc
    assert looks_binary(decode_text(b"\x7fELF\x02\x01\x01" + b"\x00" * 200)) and not looks_binary(SPEC)


@pytest.mark.parametrize("atype,name,data", [
    (T.API, "openapi.json", SPEC),
    (T.API, "openapi16.json", SPEC.encode("utf-16")),
    (T.API, "swagger.yaml", "swagger: '2.0'\nhost: api.test\npaths:\n  /u:\n    get: {}\n"),
    (T.API, "paths-only.json", json.dumps({"paths": {"/u": {}}})),
    (T.MOBILE, "app.apk", _zip({"AndroidManifest.xml": b"\x03\x00", "classes.dex": b"dex\n"})),
    (T.MOBILE, "app.ipa", _zip({"Payload/Bank.app/Info.plist": b"<plist/>"})),
])
def test_real_inputs_are_accepted(tmp_path, atype, name, data):
    assert file_problem(atype, _write(tmp_path, name, data)) is None


@pytest.mark.parametrize("atype,name,data,expect", [
    (T.API, "router.cfg", IOS, "isn't an OpenAPI or Swagger document"),
    (T.API, "capture.har", (FIX / "deepscan_sample.har").read_text(), "no \"paths\""),
    (T.API, "tool", b"\x7fELF" + b"\x00" * 64, "binary file"),
    (T.MOBILE, "router.cfg", IOS, "isn't an Android or iOS app"),
    (T.MOBILE, "src.zip", _zip({"app.py": b"print(1)"}), "isn't an Android or iOS app"),
    (T.MOBILE, "app.aab", _zip({"base/manifest/AndroidManifest.xml": b"x"}), "Android App Bundle"),
])
def test_wrong_inputs_are_refused_with_what_was_expected(tmp_path, atype, name, data, expect):
    why = file_problem(atype, _write(tmp_path, f"0123456789abcdef0123456789abcdef-{name}", data))
    assert why and expect in why, why
    assert why.startswith(name)                      # named as uploaded, not by its stored path


def test_missing_files_and_folders_are_named(tmp_path):
    assert file_problem(T.MOBILE, tmp_path / "gone.apk") == "gone.apk wasn't found on the server."
    assert "is a folder" in file_problem(T.API, tmp_path)
    assert display_name("/x/uploads/t/0123456789abcdef0123456789abcdef-app.apk") == "app.apk"


def test_a_failing_recogniser_never_blocks_a_scan(tmp_path, monkeypatch):
    monkeypatch.setitem(recognize._CHECKS, T.MOBILE, lambda p, n: 1 / 0)
    assert file_problem(T.MOBILE, _write(tmp_path, "x", "anything")) is None


def test_types_without_a_file_are_not_checked(tmp_path):
    assert asset_file_problem(Asset(type=T.WEB, identifier="https://app.test")) is None
    good, bad = _write(tmp_path, "spec.json", SPEC), _write(tmp_path, "router.cfg", IOS)
    assert asset_file_problem(Asset(type=T.API, identifier="https://api.test",
                                    metadata={"openapi_spec": good})) is None
    assert "isn't an OpenAPI" in asset_file_problem(Asset(type=T.API, identifier="https://api.test",
                                                          metadata={"openapi_spec": bad}))
    assert asset_file_problem(Asset(type=T.API, identifier="https://api.test/openapi.json")) is None


def test_an_app_uploaded_under_another_name_is_still_analysed(tmp_path, monkeypatch):
    import pentestiq.integrations.mobile_native as mn
    apk = _write(tmp_path, "upload.bin", _zip({"AndroidManifest.xml": b"\x03\x00", "classes.dex": b"dex\n"}))
    calls = []
    monkeypatch.setattr(mn, "analyze_apk", lambda asset, path: calls.append(path) or [])
    assert mn.mobile_kind(apk) == "apk"
    mn.analyze_mobile(Asset(type=T.MOBILE, identifier=apk), apk)
    assert calls == [apk]


def test_a_wrong_file_is_noted_and_not_scanned(tmp_path):
    import pentestiq.modules  # noqa: F401 - registers the modules
    from pentestiq.core.registry import registry
    from pentestiq.core.workflow import WorkflowRunner
    cfg = _write(tmp_path, "0123456789abcdef0123456789abcdef-router.cfg", IOS)
    eng = Engagement(name="t", scope=Scope(in_scope=[cfg]), assets=[Asset(type=T.MOBILE, identifier=cfg)])
    out = WorkflowRunner(AppConfig(data_dir=str(tmp_path)), LOG, registry).run(eng)
    assert out.findings == []
    assert len(out.run_notes) == 1 and out.run_notes[0].startswith(
        "router.cfg isn't an Android or iOS app") and "Nothing was scanned" in out.run_notes[0]


def test_an_api_spec_without_an_address_is_reviewed_but_not_probed(tmp_path, monkeypatch):
    from pentestiq.integrations.nuclei_tool import NucleiIntegration
    from pentestiq.modules.api import ApiModule
    probed = []
    monkeypatch.setattr(NucleiIntegration, "scan", lambda self, a, c=None: probed.append(a) or [])
    monkeypatch.setattr(ApiModule, "_native_checks", lambda self, ctx, cx=None: probed.append(ctx) or [])
    spec = _write(tmp_path, "spec.json", json.dumps(
        {"openapi": "3.0.0", "servers": [{"url": "/v1"}], "paths": {"/users/{id}": {"get": {}}}}))
    eng = Engagement(name="t", assets=[Asset(type=T.API, identifier=spec, label="Billing API")])
    found = ApiModule().assess(ModuleContext(engagement=eng, asset=eng.assets[0], config=AppConfig(), logger=LOG))
    assert probed == []
    assert any(f.title == "API defines no authentication scheme" for f in found)
    assert eng.run_notes == ["Billing API: the spec gives no absolute server address and none was "
                             "entered, so only the spec was reviewed. Add the API's base URL to run "
                             "the live checks."]


def test_an_api_spec_with_an_address_is_probed(tmp_path, monkeypatch):
    from pentestiq.integrations.nuclei_tool import NucleiIntegration
    from pentestiq.modules.api import ApiModule
    probed = []
    monkeypatch.setattr(NucleiIntegration, "scan", lambda self, a, c=None: probed.append("templates") or [])
    monkeypatch.setattr(ApiModule, "_native_checks", lambda self, ctx, cx=None: probed.append("checks") or [])
    spec = _write(tmp_path, "spec.json", SPEC)
    eng = Engagement(name="t", assets=[Asset(type=T.API, identifier="https://api.test",
                                             metadata={"openapi_spec": spec})])
    ApiModule().assess(ModuleContext(engagement=eng, asset=eng.assets[0], config=AppConfig(), logger=LOG))
    assert probed == ["templates", "checks"] and eng.run_notes == []


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "a.db")
    c = TestClient(create_app(store=SqliteEngagementStore(db),
                              auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                              config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    return c, {"Authorization": "Bearer " + tok}, tmp_path


def _up(c, H, name, data, atype):
    return c.post("/engagements/upload", headers=H, data={"asset_type": atype},
                  files={"file": (name, data if isinstance(data, bytes) else data.encode(),
                                  "application/octet-stream")})


@pytest.mark.parametrize("atype,name,data,expect", [
    ("api", "cisco_config.txt", (FIX / "cisco_config.txt").read_text(), "isn't an OpenAPI or Swagger document"),
    ("mobile", "notes.apk", b"PKfake", "isn't an Android or iOS app"),
])
def test_upload_refuses_a_file_that_isnt_its_type(api, atype, name, data, expect):
    c, H, tmp = api
    r = _up(c, H, name, data, atype)
    assert r.status_code == 422 and r.json()["detail"].startswith(name) and expect in r.json()["detail"]
    assert c.get("/engagements", headers=H).json() == []
    assert not [p for p in (tmp / "uploads").rglob("*") if p.is_file()]


def test_upload_accepts_a_real_spec(api):
    c, H, _ = api
    assert _up(c, H, "openapi.json", (FIX / "openapi_sample.json").read_text(), "api").status_code == 201
