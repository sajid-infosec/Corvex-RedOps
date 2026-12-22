"""SARIF 2.1.0 reporting-layer export + finding push-out.

Covers the interchange shape (valid JSON, version, one run, driver name,
result count, level mapping), the Corvex-RedOps enrichment carried as result
properties (CWE/CVSS/EPSS/KEV/validation/confidence), anonymization (no raw
tool names), graceful empty-engagement handling, and the push-out transports
(no-op without a destination, file write, mocked webhook POST — never live).
"""
from __future__ import annotations

import json

from pentestiq.reporting.sarif import (
    findings_to_sarif, engagement_to_sarif, engagement_to_sarif_json, push_findings,
)
from pentestiq.reporting import ReportGenerator
from pentestiq.models import (
    Finding, Asset, AssetType, Severity, CVSS, Confidence, Validation,
    ValidationResult, Engagement, Scope,
)


def _findings():
    """One finding per severity, exercising the level map + enrichment signals."""
    return [
        Finding(asset=Asset(type=AssetType.INFRA, identifier="10.0.0.10"),
                title="Log4Shell RCE", category="A08:2021", severity=Severity.CRITICAL,
                cvss=CVSS(base_score=10.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
                references=["CVE-2021-44228",
                            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                location="443/tcp", source_tools=["nuclei"]),
        Finding(asset=Asset(type=AssetType.WEB, identifier="https://shop.example.com"),
                title="Reflected XSS in search", category="A03:2021", severity=Severity.HIGH,
                references=["CWE-79", "https://owasp.org/xss"], location="/s?q= [q]",
                confidence=Confidence.HIGH,
                validation=Validation(attempted=True, result=ValidationResult.CONFIRMED),
                remediation="Encode output.", source_tools=["semgrep"]),
        Finding(asset=Asset(type=AssetType.WEB, identifier="https://shop.example.com",
                            metadata={"epss": 0.9721, "kev": True}),
                title="Known-exploited CMS flaw", category="CWE-98", severity=Severity.MEDIUM,
                location="/wp"),
        Finding(asset=Asset(type=AssetType.INFRA, identifier="10.0.0.11"),
                title="TLS 1.0 enabled", category="weak-tls", severity=Severity.LOW,
                location="443/tcp"),
        Finding(asset=Asset(type=AssetType.INFRA, identifier="10.0.0.12"),
                title="Server banner disclosed", category="info-leak", severity=Severity.INFO,
                location="80/tcp"),
    ]


def _eng(findings=None):
    return Engagement(name="ext", scope=Scope(name="s"),
                      findings=_findings() if findings is None else findings)


# ---- interchange shape --------------------------------------------------
def test_export_is_valid_json_and_sarif_210():
    doc = engagement_to_sarif(_eng())
    # valid JSON (serialises and parses back identically)
    reparsed = json.loads(json.dumps(doc))
    assert reparsed == doc
    assert doc["version"] == "2.1.0"
    assert "sarif" in doc["$schema"].lower()


def test_one_run_and_driver_name():
    doc = engagement_to_sarif(_eng())
    assert len(doc["runs"]) == 1
    assert doc["runs"][0]["tool"]["driver"]["name"] == "Corvex-RedOps"
    assert doc["runs"][0]["tool"]["driver"]["informationUri"]


def test_results_count_equals_findings():
    fs = _findings()
    doc = findings_to_sarif(fs)
    assert len(doc["runs"][0]["results"]) == len(fs)


def test_level_mapping():
    doc = engagement_to_sarif(_eng())
    by_title = {r["message"]["text"]: r for r in doc["runs"][0]["results"]}
    assert by_title["Log4Shell RCE"]["level"] == "error"          # critical -> error
    assert by_title["Reflected XSS in search"]["level"] == "error"  # high -> error
    assert by_title["Known-exploited CMS flaw"]["level"] == "warning"  # medium -> warning
    assert by_title["TLS 1.0 enabled"]["level"] == "note"          # low -> note
    assert by_title["Server banner disclosed"]["level"] == "none"  # info -> none


# ---- enrichment properties ---------------------------------------------
def test_cwe_in_result_properties():
    doc = engagement_to_sarif(_eng())
    xss = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Reflected XSS in search")
    assert xss["properties"]["cwe"] == "CWE-79"


def test_cvss_vector_and_score_surface():
    doc = engagement_to_sarif(_eng())
    rce = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Log4Shell RCE")
    assert rce["properties"]["cvss"] == 10.0
    assert rce["properties"]["cvssVector"].startswith("CVSS:3.1/")


def test_epss_and_kev_when_present():
    doc = engagement_to_sarif(_eng())
    cms = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Known-exploited CMS flaw")
    assert cms["properties"]["epss"] == 0.9721
    assert cms["properties"]["kev"] is True
    # KEV also inferred from a CISA reference on the RCE finding
    rce = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Log4Shell RCE")
    assert rce["properties"]["kev"] is True


def test_validation_and_confidence_always_present():
    doc = engagement_to_sarif(_eng())
    xss = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Reflected XSS in search")
    assert xss["properties"]["validation"] == "confirmed"
    assert xss["properties"]["confidence"] == "high"
    # a finding with defaults still carries deterministic values
    banner = next(r for r in doc["runs"][0]["results"]
                  if r["message"]["text"] == "Server banner disclosed")
    assert banner["properties"]["validation"] == "not_attempted"
    assert banner["properties"]["confidence"] == "medium"


def test_rules_deduplicated_and_help_from_remediation():
    # two findings share category A03:2021 but have distinct rule ids (dedup_key),
    # so distinct rules; the XSS rule's help comes from its remediation.
    doc = engagement_to_sarif(_eng())
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))                 # no duplicate rule ids
    xss = next(r for r in doc["runs"][0]["results"]
               if r["message"]["text"] == "Reflected XSS in search")
    rule = next(r for r in rules if r["id"] == xss["ruleId"])
    assert "Encode output." in rule["help"]["text"]


def test_no_raw_tool_names_leak():
    # source_tools carry raw engine names; they must never appear on the surface.
    blob = engagement_to_sarif_json(_eng())
    low = blob.lower()
    for raw in ("nuclei", "semgrep", "nmap", "trivy", "zap"):
        assert raw not in low
    assert "Corvex-RedOps" in blob


# ---- empty engagement ---------------------------------------------------
def test_empty_engagement_is_valid_empty_log():
    doc = engagement_to_sarif(_eng(findings=[]))
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


# ---- round-trip still works through the enriched builder ----------------
def test_enriched_log_still_imports():
    from pentestiq.ingest import import_findings
    doc = engagement_to_sarif(_eng())
    res = import_findings(json.dumps(doc).encode(), importer="sarif", prioritize=False)
    assert res.imported_count == len(_findings())
    assert any(f.category == "A08:2021" for f in res.findings)


# ---- push-out -----------------------------------------------------------
def test_push_no_destination_is_noop():
    out = push_findings(_eng(), None)
    assert out["pushed"] is False and out["transport"] == "none"
    assert out["results"] == len(_findings())
    assert push_findings(_eng(), "")["pushed"] is False   # empty string too


def test_push_to_file_writes_valid_sarif(tmp_path):
    dest = tmp_path / "nested" / "out.sarif"
    out = push_findings(_eng(), str(dest))
    assert out["pushed"] is True and out["transport"] == "file"
    assert dest.exists()
    doc = json.loads(dest.read_text())
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == len(_findings())


def test_push_to_webhook_uses_injected_sender():
    sent = {}

    def fake_post(url, headers, body):
        sent["url"] = url
        sent["headers"] = headers
        sent["body"] = body
        return 202, '{"ok": true}'

    out = push_findings(_eng(), "https://ci.example.com/sarif", http_post=fake_post)
    assert out["pushed"] is True and out["transport"] == "webhook"
    assert out["status"] == 202
    # the sender received the SARIF log as a dict, correctly typed
    assert sent["url"] == "https://ci.example.com/sarif"
    assert sent["headers"]["Content-Type"] == "application/sarif+json"
    assert sent["body"]["version"] == "2.1.0"
    assert len(sent["body"]["runs"][0]["results"]) == len(_findings())


def test_push_webhook_non_2xx_reports_not_pushed():
    out = push_findings(_eng(), "https://ci.example.com/sarif",
                        http_post=lambda u, h, b: (500, "boom"))
    assert out["pushed"] is False and out["status"] == 500


def test_push_webhook_transport_error_does_not_raise():
    def boom(url, headers, body):
        raise OSError("connection refused")

    out = push_findings(_eng(), "https://ci.example.com/sarif", http_post=boom)
    assert out["pushed"] is False and "error" in out


# ---- file dispatcher registration ---------------------------------------
def test_report_generator_emits_sarif_file(tmp_path):
    paths = ReportGenerator().generate(_eng(), str(tmp_path), formats=("sarif",))
    assert "sarif" in paths
    doc = json.loads((tmp_path / "report.sarif").read_text())
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "Corvex-RedOps"
