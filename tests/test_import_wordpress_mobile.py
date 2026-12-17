"""Import of WordPress-scan and mobile-analysis JSON reports.

Found in the live console run: both report types were refused ("no findings could be
parsed"). Checking the parsers against real reports from the lab showed more: the
mobile parser read manifest issues from a key current reports no longer use (so it
imported none), and issues that share a section (every exported activity, every
interesting WordPress finding, each advisory of one plugin) were merged into one.
The fixtures below follow the layout of those real reports.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.ingest import detect_importer, import_findings
from pentestiq.models.finding import native_rule_id
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

WP = {
    "start_time": 1797154000, "target_url": "http://blog.example.com/", "target_ip": "192.0.2.10",
    "effective_url": "http://blog.example.com/",
    "interesting_findings": [
        {"url": "http://blog.example.com/", "to_s": "Headers", "type": "headers", "found_by": "Headers (Passive Detection)",
         "confidence": 100, "interesting_entries": ["Server: Apache/2.4.65 (Debian)"]},
        {"url": "http://blog.example.com/robots.txt", "to_s": "robots.txt found: http://blog.example.com/robots.txt",
         "type": "robots_txt", "confidence": 100},
        {"url": "http://blog.example.com/xmlrpc.php", "to_s": "XML-RPC seems to be enabled", "type": "xmlrpc",
         "confidence": 100},
        {"url": "http://blog.example.com/readme.html", "to_s": "WordPress readme found", "type": "readme",
         "confidence": 100},
    ],
    "version": {"number": "6.4.1", "status": "insecure", "vulnerabilities": [
        {"title": "WP < 6.4.2 - Unauthenticated POP Chain", "fixed_in": "6.4.2",
         "references": {"cve": ["2023-6000"], "wpvulndb": ["aaaa-1111"]}}]},
    "main_theme": {"slug": "twentytwentyfour", "version": {"number": "1.0"}, "vulnerabilities": []},
    "plugins": {"contact-form-7": {"slug": "contact-form-7", "version": {"number": "5.1.0"}, "vulnerabilities": [
        {"title": "Contact Form 7 < 5.3.2 - Unrestricted File Upload", "fixed_in": "5.3.2",
         "references": {"cve": ["2020-35489"], "wpvulndb": ["bbbb-2222"]}},
        {"title": "Contact Form 7 < 5.8.4 - Authenticated Arbitrary File Upload", "fixed_in": "5.8.4",
         "references": {"cve": ["2023-6449"], "wpvulndb": ["cccc-3333"]}}]}},
    "users": {"labadmin": {"id": 1}},
    "vuln_api": {"error": "No WPScan API Token given"},
}

APK = {
    "file_name": "a3c3-InsecureBank.apk", "app_name": "InsecureBank", "package_name": "com.example.bank",
    "app_type": "apk", "md5": "0" * 32,
    "manifest_analysis": {"manifest_findings": [
        {"rule": "vulnerable_os_version", "severity": "high", "name": "",
         "title": "App can be installed on a vulnerable unpatched Android version 4.0.3-4.0.4, [minSdk=15]",
         "description": "This application can be installed on an older version of android."},
        {"rule": "exported_protection", "severity": "warning", "name": "com.example.bank.PostLogin",
         "title": "<strong>Activity</strong> (com.example.bank.PostLogin) is not Protected. <br>[android:exported=true]",
         "description": "An Activity is found to be shared with other apps on the device."},
        {"rule": "exported_protection", "severity": "warning", "name": "com.example.bank.DoTransfer",
         "title": "<strong>Activity</strong> (com.example.bank.DoTransfer) is not Protected. <br>[android:exported=true]",
         "description": "An Activity is found to be shared with other apps on the device."},
        {"rule": "app_is_debuggable", "severity": "high", "title": "Debug Enabled For App <br>[android:debuggable=true]",
         "description": "Debugging was enabled on the app."},
    ], "manifest_summary": {"high": 2, "warning": 2, "info": 0, "suppressed": 0}},
    "network_security": {"network_findings": [
        {"scope": ["*"], "severity": "high", "description": "Base config is insecurely configured to permit clear text traffic to all domains."}],
        "network_summary": {}},
    "certificate_analysis": {"certificate_findings": [
        ["info", "Application is signed with a code signing certificate", "Signed Application"],
        ["high", "Application is signed with v1 signature scheme, making it vulnerable to Janus vulnerability", "Janus"]]},
    "code_analysis": {"findings": {}, "summary": {}},
    "binary_analysis": [],
    "permissions": {"android.permission.READ_SMS": {"status": "dangerous", "info": "read SMS"}},
    "secrets": ['"loginscreen_password" : "Password:"', '"loginscreen_username" : "Username:"',
                '"db_password" : "password"', "Y6D/YxzOCnVSZVsavLV5KYCoa8QyT30GvMdLessm7RE="],
    "appsec": {"high": [{"title": "Debug Enabled For App", "description": "x", "section": "manifest"}],
               "security_score": 32},
}

IPA = {
    "file_name": "79a2-VulnBank.ipa", "app_name": "VulnBank", "bundle_id": "com.example.vulnbank", "app_type": "ipa",
    "ats_analysis": {"ats_findings": [
        {"issue": "App Transport Security AllowsArbitraryLoads is allowed", "severity": "high",
         "description": "ATS restrictions are disabled for all network connections."},
        {"issue": "NSExceptionDomains", "severity": "info", "description": "api.example.com"},
        {"issue": "NSExceptionMinimumTLSVersion set to TLSv1.0 on api.example.com", "severity": "high",
         "description": "The minimum TLS version is 1.0."}], "ats_summary": {}},
    "binary_analysis": {"findings": {
        "Application is debuggable (get-task-allow enabled)": {
            "detailed_desc": "The application is signed with the get-task-allow entitlement set to true.",
            "severity": "high", "cvss": 7.5, "cwe": "CWE-489: Active Debug Code",
            "owasp-mobile": "M7: Insufficient Binary Protection", "masvs": "MSTG-RESILIENCE-2"},
        "Binary has PIE": {"detailed_desc": "PIE is enabled.", "severity": "secure", "cwe": ""}},
        "summary": {}},
    "code_analysis": {"findings": {}, "summary": {}},
    "secrets": [],
    "appsec": {"high": [], "security_score": 40},
}


def _imp(doc):
    data = json.dumps(doc).encode()
    return import_findings(data, filename="report.json", prioritize=False)


# --------------------------------------------------------------- detection
@pytest.mark.parametrize("doc, name", [(WP, "wpscan"), (APK, "mobsf"), (IPA, "mobsf")])
def test_reports_are_detected(doc, name):
    assert detect_importer("report.json", json.dumps(doc).encode()).name == name


@pytest.mark.parametrize("doc", [
    {"target_url": "http://x/", "results": [{"title": "t", "severity": "high"}]},       # a loose JSON export
    {"findings": [{"title": "t", "severity": "low", "package_name": "x"}]},
    [{"app_name": "x", "title": "y"}],
])
def test_other_json_is_left_to_the_generic_importer(doc):
    assert detect_importer("report.json", json.dumps(doc).encode()).name == "generic-json"


# ------------------------------------------------------------- WordPress
def test_wordpress_report_keeps_every_issue():
    r = _imp(WP)
    titles = sorted(f.title for f in r.findings)
    assert r.merged_count == 0 and len(r.findings) == 8
    assert sum("Contact Form 7" in t for t in titles) == 2            # two advisories of one plugin
    assert sum(t.startswith("Interesting finding") for t in titles) == 4
    core = next(f for f in r.findings if f.title.startswith("WordPress core"))
    assert "6.4.2" in core.remediation and any("CVE-2023-6000" in x for x in core.references)
    assert {f.asset.identifier for f in r.findings} == {"http://blog.example.com"}


def test_wordpress_ids_are_stable_across_runs():
    a, b = _imp(WP), _imp(json.loads(json.dumps(WP).replace("Apache/2.4.65", "Apache/2.4.66")))
    assert sorted(f.dedup_key for f in a.findings) == sorted(f.dedup_key for f in b.findings)


# ------------------------------------------------------------------ mobile
def test_android_report_reads_current_manifest_layout_and_keeps_each_component():
    r = _imp(APK)
    man = [f for f in r.findings if f.category == "mobile-manifest"]
    assert r.merged_count == 0 and len(man) == 4
    assert {f.title for f in man} >= {"Activity (com.example.bank.PostLogin) is not Protected. [android:exported=true]",
                                      "Activity (com.example.bank.DoTransfer) is not Protected. [android:exported=true]"}
    assert any(f.category == "mobile-transport" for f in r.findings)
    assert [f.title for f in r.findings if f.category == "mobile-certificate"] == [
        "Application is signed with a code signing certificate",
        "Application is signed with v1 signature scheme, making it vulnerable to Janus vulnerability"]


def test_screen_labels_are_not_secrets_but_weak_values_are():
    secrets = [f.title for f in _imp(APK).findings if f.category == "mobile-secret"]
    assert not any("Password:" in t or "Username:" in t for t in secrets)
    assert "Possible hardcoded secret: db_password" in secrets and len(secrets) == 2
    assert not any(": password" in t or '"password"' in t for t in secrets)     # the value stays out of titles


def test_ios_report_transport_and_binary_findings_without_positives():
    r = _imp(IPA)
    titles = {f.title for f in r.findings}
    assert "App Transport Security AllowsArbitraryLoads is allowed" in titles
    assert "NSExceptionMinimumTLSVersion set to TLSv1.0 on api.example.com" in titles
    dbg = next(f for f in r.findings if "debuggable" in f.title)
    assert dbg.category.startswith("CWE-489") and any("MSTG-RESILIENCE-2" in x for x in dbg.references)
    assert "Binary has PIE" not in titles                              # a passed check is not an issue
    assert {f.asset.identifier for f in r.findings} == {"79a2-VulnBank.ipa"}


def test_component_names_in_parentheses_keep_issues_apart():
    a = native_rule_id("x", "Activity (com.example.bank.PostLogin) is not Protected")
    b = native_rule_id("x", "Activity (com.example.bank.DoTransfer) is not Protected")
    assert a != b
    assert native_rule_id("x", "Kerberoastable accounts (3)") == native_rule_id("x", "Kerberoastable accounts (12)")


# --------------------------------------------------------------------- API
def test_console_import_files_an_engagement(tmp_path):
    db = str(tmp_path / "pentestiq.db")
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=SqliteEngagementStore(db), auth=auth, config=AppConfig(data_dir=str(tmp_path))))
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    H = {"Authorization": "Bearer " + tok}
    for doc, n in ((WP, 8), (APK, 10)):
        r = c.post("/engagements/ingest", headers=H, files={"file": ("report.json", json.dumps(doc).encode(), "application/json")})
        assert r.status_code == 201, r.text
        eng = c.get(f"/engagements/{r.json()['engagement_id']}", headers=H).json()["engagement"]
        assert len(eng["findings"]) == n
    names = {i["name"]: i["format"] for i in c.get("/ingest/importers", headers=H).json()}
    assert names["wpscan"] == "WordPress scan (JSON)" and names["mobsf"] == "Mobile app analysis (JSON)"
