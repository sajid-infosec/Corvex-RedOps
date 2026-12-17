"""N2 (17 Dec live re-test): mobile-analysis secrets never show their value, and nameless strings
are one finding to review, not one medium each.

Baseline: InsecureBankv2 gave 23 findings titled "Possible hardcoded secret: <the string>",
each MEDIUM, all bare Base64 values (14 of 32 bytes, 9 of 48) with no name attached: 23 of
the 39 imported findings and 30 of 39 mediums. The desktop and secret engines redact.
"""
from __future__ import annotations

import base64
import json

from pentestiq.ingest import import_findings
from pentestiq.integrations.mobsf_tool import MobsfIntegration, _secret_findings
from pentestiq.models import Asset, AssetType, Severity

APP = Asset(type=AssetType.MOBILE, identifier="InsecureBank.apk")


def _b64(n: int, seed: int) -> str:
    return base64.b64encode(bytes((seed * 7 + i * 13) % 251 + 1 for i in range(n))).decode()


# shaped like the real report: 14 Base64 of 32 bytes (with "=" padding), 9 of 48
BARE = [_b64(32, i) for i in range(14)] + [_b64(48, 100 + i) for i in range(9)]
REPORT = {"app_name": "InsecureBank", "package_name": "com.example.bank", "security_score": 32,
          "permissions": {}, "manifest_analysis": {"manifest_findings": []}, "code_analysis": {},
          "secrets": ['"loginscreen_password" : "Password:"', '"loginscreen_username" : "Username:"'] + BARE}


def _blob(findings) -> str:
    return json.dumps([f.model_dump(mode="json") for f in findings])


def test_nameless_strings_are_one_low_finding_that_shows_none_of_them():
    fs = _secret_findings(APP, REPORT["secrets"])
    assert len(fs) == 1
    f = fs[0]
    assert f.title == "Unnamed high-entropy strings embedded in the app (23)"
    assert f.severity == Severity.LOW and f.category == "mobile-secret"
    assert f.evidence[0].description.startswith("14 are Base64 of 32 bytes, 9 are Base64 of 48 bytes.")
    assert len(f.evidence) == 21                                  # the summary plus the first 20
    blob = _blob(fs)
    assert not any(v in blob for v in BARE)
    assert all("…" in e.description for e in f.evidence[1:])


def test_base64_padding_is_not_read_as_an_empty_key():
    padded = [v for v in BARE if v.endswith("=")]
    assert padded                                                 # "abc…xyz=" once looked like "key="
    assert _secret_findings(APP, padded)[0].title.endswith(f"({len(padded)})")


def test_named_secrets_are_one_finding_per_key_with_the_value_redacted():
    fs = _secret_findings(APP, ['"db_password" : "hunter2hunter2"', 'db_password = "s3cond-v4lue!"',
                                'api_token : "tok_live_9f8e7d6c5b4a"', '"loginscreen_password" : "Password:"'])
    by = {f.title: f for f in fs}
    assert set(by) == {"Possible hardcoded secret: db_password", "Possible hardcoded secret: api_token"}
    assert [e.description for e in by["Possible hardcoded secret: db_password"].evidence] == [
        "db_password: hun…r2 (14 chars)", "db_password: s3c…e! (13 chars)"]
    assert all(f.severity == Severity.MEDIUM for f in fs)
    for v in ("hunter2hunter2", "s3cond-v4lue!", "tok_live_9f8e7d6c5b4a"):
        assert v not in _blob(fs)


def test_placeholder_values_and_labels_are_left_out():
    assert _secret_findings(APP, ['api_key : "AIzaSyDEMOxxxxxxxxxxxxxxxxxxxxxxxxx"',
                                  'aws_secret : "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
                                  '"loginscreen_username" : "Username:"', "", None]) == []


def test_rule_ids_follow_the_name_not_the_value():
    """A rescan after the value changes updates the same finding instead of opening another."""
    a = _secret_findings(APP, ['"db_password" : "first-value-1"'] + BARE[:3])
    b = _secret_findings(APP, ['"db_password" : "other-value-2"'] + BARE[5:9])
    assert [f.rule_id for f in a] == [f.rule_id for f in b]
    assert a[0].dedup_key == b[0].dedup_key


def test_the_full_parse_and_the_import_use_the_same_rules():
    raw = json.dumps(REPORT)
    parsed = [f for f in MobsfIntegration().parse(raw, APP) if f.category == "mobile-secret"]
    assert [f.title for f in parsed] == ["Unnamed high-entropy strings embedded in the app (23)"]
    imported = import_findings(raw.encode(), filename="report.json", importer=None, intel=None, prioritize=False)
    sec = [f for f in imported.findings if f.category == "mobile-secret"]
    assert [f.title for f in sec] == ["Unnamed high-entropy strings embedded in the app (23)"]
    assert not any(v in _blob(imported.findings) for v in BARE)
