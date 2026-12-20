"""Mobile coverage (kit 1.0.0, reworked): sensitive permissions, exports guarded by a permission any
app can get, providers that grant URI access, ATS media / old TLS / no forward secrecy, UIWebView in
the app's code, and Janus on v1+v2 apps that install on Android 5-6 (N6)."""
from __future__ import annotations

import importlib.util
import io
import os
import plistlib
import struct
import sys
import zipfile

from pentestiq.integrations.mobile_native import (
    _apk_manifest_findings, _ipa_plist_findings, _protection_base, analyze_apk, analyze_ipa)
from pentestiq.models import Asset, AssetType, Severity

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools", "mobile_benchmark"))
import mobbench  # noqa: E402

PREMIUM = importlib.util.find_spec("pentestiq.integrations.desktop_native") is not None


def _asset(p="app"):
    return Asset(type=AssetType.MOBILE, identifier=p)


def _manifest(*body, perms=(), declared=None, min_sdk=26):
    ev = [("start", "manifest", {"package": "com.example.bank"}),
          ("start", "uses-sdk", {"minSdkVersion": str(min_sdk), "targetSdkVersion": "33"}), ("end", "uses-sdk", {})]
    ev += [x for p in perms for x in (("start", "uses-permission", {"name": p}), ("end", "uses-permission", {}))]
    for name, level in (declared or {}).items():
        ev += [("start", "permission", {"name": name, "protectionLevel": level}), ("end", "permission", {})]
    ev.append(("start", "application", {"allowBackup": "false"}))
    for kind, attrs in body:
        ev += [("start", kind, attrs), ("end", kind, {})]
    return ev + [("end", "application", {}), ("end", "manifest", {})]


def _titles(events):
    return {f.title: f for f in _apk_manifest_findings(_asset(), events)}


def _has(titles, part):
    return [t for t in titles if part in t]


# ------------------------------------------------------------------ permissions
def test_sensitive_permissions_info_and_high_risk_low():
    t = _titles(_manifest(perms=["android.permission.INTERNET", "android.permission.CAMERA"]))
    f = t[_has(t, "Sensitive permissions requested")[0]]
    assert f.severity == Severity.INFO and f.evidence[0].description == "CAMERA"
    t = _titles(_manifest(perms=["android.permission.READ_SMS", "android.permission.CAMERA"]))
    f = t[_has(t, "Sensitive permissions requested")[0]]
    assert f.severity == Severity.LOW and "READ_SMS" in f.remediation


def test_ordinary_permissions_are_not_listed():
    assert not _has(_titles(_manifest(perms=["android.permission.INTERNET", "com.vendor.permission.CAMERA"])),
                    "Sensitive permissions")


# ------------------------------------------------------------------ guarded exports
def test_protection_level_read_from_numbers_and_words():
    assert [_protection_base(v) for v in ("0", "1", "2", "0x12", "18", "signature|privileged", "normal", "")] \
        == [0, 1, 2, 2, 2, 2, 0, 0]


def test_export_guarded_by_a_normal_permission_is_reported():
    ev = _manifest(("activity", {"name": ".Admin", "exported": "true", "permission": "com.example.bank.ADMIN"}),
                   declared={"com.example.bank.ADMIN": "0"})
    t = _titles(ev)
    assert t[_has(t, "guarded by a permission any app can get: .Admin")[0]].severity == Severity.MEDIUM
    assert not _has(t, "without permission guard")


def test_signature_guard_or_a_guard_declared_elsewhere_is_fine():
    for level in ("2", "0x12"):
        ev = _manifest(("service", {"name": ".Sync", "exported": "true", "permission": "com.example.bank.SYNC"}),
                       declared={"com.example.bank.SYNC": level})
        assert not _has(_titles(ev), ".Sync"), level
    ev = _manifest(("service", {"name": ".Job", "exported": "true", "permission": "android.permission.BIND_JOB_SERVICE"}))
    assert not _has(_titles(ev), ".Job")


def test_exported_provider_that_grants_uri_access():
    ev = _manifest(("provider", {"name": ".Files", "exported": "true", "grantUriPermissions": "true",
                                 "permission": "com.example.bank.FILES"}),
                   declared={"com.example.bank.FILES": "signature"})
    t = _titles(ev)
    assert t[_has(t, "can grant URI access: .Files")[0]].severity == Severity.LOW
    private = _manifest(("provider", {"name": ".Files", "exported": "false", "grantUriPermissions": "true"}))
    assert not _has(_titles(private), "URI access")


# ------------------------------------------------------------------ ATS
def test_ats_old_tls_no_forward_secrecy_and_media():
    info = {"NSAppTransportSecurity": {
        "NSAllowsArbitraryLoadsForMedia": True,
        "NSExceptionDomains": {"old.example": {"NSExceptionMinimumTLSVersion": "TLSv1.0"},
                               "legacy.example": {"NSExceptionRequiresForwardSecrecy": False},
                               "good.example": {"NSExceptionMinimumTLSVersion": "TLSv1.2"}}}}
    t = {f.title: f for f in _ipa_plist_findings(_asset(), info, "Info.plist")}
    assert t["ATS exception allows TLS 1.0/1.1 for 1 domain(s)"].severity == Severity.MEDIUM
    assert "old.example (TLSv1.0)" in t["ATS exception allows TLS 1.0/1.1 for 1 domain(s)"].evidence[0].description
    assert t["ATS exception drops forward secrecy for 1 domain(s)"].severity == Severity.LOW
    assert t["ATS disabled for media (NSAllowsArbitraryLoadsForMedia=true)"].severity == Severity.LOW


def test_ats_strong_exceptions_are_quiet():
    info = {"NSAppTransportSecurity": {"NSExceptionDomains": {
        "api.example": {"NSExceptionMinimumTLSVersion": "TLSv1.3", "NSExceptionRequiresForwardSecrecy": True}}}}
    assert _ipa_plist_findings(_asset(), info, "Info.plist") == []


# ------------------------------------------------------------------ UIWebView
def _ipa(tmp_path, files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "App"}))
        for n, data in files.items():
            z.writestr(f"Payload/App.app/{n}", data)
    p = tmp_path / "app.ipa"
    p.write_bytes(buf.getvalue())
    return [f for f in analyze_ipa(_asset(str(p)), str(p)) if "UIWebView" in f.title]


MACHO = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0x200000, 0) + b"\x00__stack_chk_fail\x00"


def test_uiwebview_class_reference_in_a_framework_is_reported(tmp_path):
    found = _ipa(tmp_path, {"App": MACHO,
                            "Frameworks/Ads.framework/Ads": MACHO + b"_OBJC_CLASS_$_UIWebView\x00"})
    assert len(found) == 1 and found[0].severity == Severity.MEDIUM
    assert found[0].location == "Payload/App.app/Frameworks/Ads.framework/Ads"


def test_the_word_uiwebview_alone_is_not_use(tmp_path):
    assert _ipa(tmp_path, {"App": MACHO + b"migrated from UIWebView to WKWebView\x00",
                           "en.lproj/Notes.strings": b"_OBJC_CLASS_$_UIWebView\x00"}) == []


def test_swift_app_is_not_asked_for_a_c_canary(tmp_path):
    swift = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0x200000, 0) + b"\x00__swift5_types\x00"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "App"}))
        z.writestr("Payload/App.app/App", swift)
    p = tmp_path / "s.ipa"
    p.write_bytes(buf.getvalue())
    assert not [f for f in analyze_ipa(_asset(str(p)), str(p)) if "stack-smashing" in f.title]


# ------------------------------------------------------------------ Janus on Android 5-6 (N6)
def _apk(min_sdk: int, signing_block: bool) -> bytes:
    from tests.test_mobile_janus import _with_signing_block
    from tools.mobile_benchmark.mobbench_corpus import _axml
    manifest = _axml([("start", "manifest", []), ("start", "uses-sdk", [("minSdkVersion", "str", str(min_sdk))]),
                      ("start", "application", [("allowBackup", "bool", False)]), ("end", "application", []),
                      ("end", "manifest", [])])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", b"dex\n035\x00")
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
        z.writestr("META-INF/CERT.RSA", b"\x30\x82release-cert")
    data = buf.getvalue()
    return _with_signing_block(data) if signing_block else data


def _janus(tmp_path, data):
    p = tmp_path / "a.apk"
    p.write_bytes(data)
    return [(f.title, f.severity) for f in analyze_apk(_asset(str(p)), str(p)) if "Janus" in f.title]


def test_janus_on_v1_v2_apps_that_install_on_android_5_or_6(tmp_path):
    assert _janus(tmp_path, _apk(21, True)) == [
        ("APK installs on Android versions that check only its v1 signature (Janus, CVE-2017-13156)", Severity.LOW)]
    assert _janus(tmp_path, _apk(24, True)) == []
    assert _janus(tmp_path, _apk(21, False)) == [
        ("APK signed only with the v1 scheme (Janus, CVE-2017-13156)", Severity.MEDIUM)]


# ------------------------------------------------------------------ benchmark
def test_benchmark_recall_and_no_fp():
    res = mobbench.run()
    assert res["recall"] == 1.0, res["coverage"]["missed"]
    assert res["fp_count"] == 0, res["false_positives"]
