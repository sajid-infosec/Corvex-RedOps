"""Multi-framework compliance mapping breadth — SOC 2, HIPAA, GDPR Art 32 and
NIST CSF 2.0 added alongside the existing OWASP / PCI / ISO / ATT&CK columns.

Covers: a finding maps to the expected control in every framework; unmapped
findings fall into the per-framework ``general`` bucket; and the engagement
coverage summary aggregates implicated controls with counts by severity — while
the original OWASP 2025 + PCI behaviour keeps working unchanged.
"""
from __future__ import annotations

import re

from pentestiq.models import Asset, AssetType, Finding, Severity, FindingStatus, Engagement
from pentestiq.reporting import (
    compliance_summary, map_finding, controls_for_finding, framework_coverage,
    compliance_section_html, compliance_section_markdown,
    FRAMEWORK_COLUMNS, FRAMEWORK_LABELS, ALL_FRAMEWORKS, MAPPING_NOTE,
)
from pentestiq.reporting import compliance as C


def _a() -> Asset:
    return Asset(type=AssetType.WEB, identifier="https://shop.example")


# --------------------------------------------------------------------------- #
# CWE-89 maps to the expected control in every framework
# --------------------------------------------------------------------------- #
def test_cwe89_maps_across_all_frameworks():
    m = map_finding(Finding(asset=_a(), title="SQLi", category="CWE-89"))
    assert m is not None
    # existing columns (must keep working)
    assert m["owasp"] == "A05:2025 — Injection"
    assert m["pci"] == "6.2.4"
    assert m["iso"] == "A.8.28"
    assert m["mitre"] == "T1190"
    # added breadth
    assert m["soc2"] == "CC8.1"                 # change management / secure SDLC
    assert m["hipaa"] == "164.312(c)(1)"        # integrity
    assert m["gdpr"] == "Art 32(1)(b)"          # security of processing (CIA)
    assert m["nist"] == "PR.PS-06"              # secure software development
    # every declared framework is present on a mapped finding
    assert set(ALL_FRAMEWORKS) <= set(m)


def test_category_mapped_finding_gets_added_frameworks_too():
    # a category-keyed finding (no CWE, no OWASP id) still resolves every framework
    m = map_finding(Finding(asset=_a(), title="Open port", category="open-port"))
    assert m is not None and m["owasp"].startswith("A02:2025")
    assert m["pci"] == "1.2.5" and m["soc2"] == "CC7.1" and m["nist"] == "PR.PS-01"
    assert all(m[fw] not in (None, "") for fw in ALL_FRAMEWORKS)


# --------------------------------------------------------------------------- #
# Unmapped -> general bucket (and map_finding still returns None)
# --------------------------------------------------------------------------- #
def test_unmapped_finding_returns_none_from_map_finding():
    # contract preserved: map_finding stays None for an unknown category
    assert map_finding(Finding(asset=_a(), title="x", category="proprietary-x")) is None


def test_unmapped_finding_falls_into_general_bucket():
    out = controls_for_finding(Finding(asset=_a(), title="x", category="proprietary-x"))
    assert out["mapped"] is False
    assert set(out["controls"]) == set(ALL_FRAMEWORKS)
    assert all(v == C.GENERAL for v in out["controls"].values())


def test_controls_for_finding_mapped_passes_through_every_framework():
    out = controls_for_finding(Finding(asset=_a(), title="SQLi", category="CWE-89"))
    assert out["mapped"] is True
    assert out["controls"]["soc2"] == "CC8.1" and out["controls"]["gdpr"] == "Art 32(1)(b)"
    assert out["labels"] == FRAMEWORK_LABELS


# --------------------------------------------------------------------------- #
# Engagement coverage summary aggregates controls + counts by severity
# --------------------------------------------------------------------------- #
def _coverage_engagement() -> Engagement:
    a = _a()
    e = Engagement(name="Coverage")
    e.add_findings([
        Finding(asset=a, title="SQLi", category="CWE-89", severity=Severity.CRITICAL),
        Finding(asset=a, title="XSS", category="CWE-79", severity=Severity.HIGH),      # also A05:2025
        Finding(asset=a, title="Weak TLS", category="weak-tls", severity=Severity.MEDIUM),  # A04:2025
        Finding(asset=a, title="Bespoke", category="proprietary-x", severity=Severity.LOW),  # unmapped
    ])
    return e


def test_framework_coverage_aggregates_by_control_and_severity():
    cov = framework_coverage(_coverage_engagement())
    assert cov["total"] == 4
    assert set(cov["frameworks"]) == set(ALL_FRAMEWORKS)

    # SOC 2: SQLi + XSS both -> CC8.1 (2 findings: 1 critical, 1 high); unmapped -> general
    soc2 = cov["frameworks"]["soc2"]
    assert soc2["CC8.1"]["total"] == 2
    assert soc2["CC8.1"]["by_severity"]["critical"] == 1
    assert soc2["CC8.1"]["by_severity"]["high"] == 1
    assert soc2["general"]["total"] == 1 and soc2["general"]["by_severity"]["low"] == 1

    # NIST: injection family -> PR.PS-06 (2), crypto -> PR.DS-02 (1 medium), unmapped -> general
    nist = cov["frameworks"]["nist"]
    assert nist["PR.PS-06"]["total"] == 2
    assert nist["PR.DS-02"]["total"] == 1 and nist["PR.DS-02"]["by_severity"]["medium"] == 1
    assert nist["general"]["total"] == 1

    # every framework accounts for all active findings (mapped controls + general)
    for fw in ALL_FRAMEWORKS:
        assert sum(b["total"] for b in cov["frameworks"][fw].values()) == cov["total"]

    assert cov["note"] == MAPPING_NOTE


# --------------------------------------------------------------------------- #
# Summary keeps OWASP + PCI working and now carries the added frameworks
# --------------------------------------------------------------------------- #
def test_summary_keeps_owasp_pci_and_adds_new_frameworks():
    comp = compliance_summary(_coverage_engagement())
    assert comp["total"] == 4 and comp["mapped"] == 3 and comp["unmapped"] == 1
    # OWASP + PCI unchanged
    assert "A05:2025 — Injection" in comp["frameworks"]["owasp"]
    assert comp["frameworks"]["pci"]["6.2.4"] == 2          # SQLi + XSS
    # added frameworks aggregated
    assert comp["frameworks"]["soc2"]["CC8.1"] == 2
    assert comp["frameworks"]["gdpr"]["Art 32(1)(b)"] >= 2
    assert set(comp["frameworks"]) == set(ALL_FRAMEWORKS)
    assert comp["note"] == MAPPING_NOTE


# --------------------------------------------------------------------------- #
# Self-contained report-section builders
# --------------------------------------------------------------------------- #
def test_section_html_lists_every_framework_and_the_caveat():
    import html as _h
    html = compliance_section_html(compliance_summary(_coverage_engagement()))
    for _, label in FRAMEWORK_COLUMNS:
        assert _h.escape(label) in html          # labels are HTML-escaped (e.g. ATT&amp;CK)
    assert "SOC 2" in html and "HIPAA" in html and "GDPR" in html and "NIST CSF" in html
    assert "<b>Note.</b>" in html and "reviewed by a qualified compliance professional" in html


def test_section_markdown_lists_frameworks_and_caveat():
    lines = compliance_section_markdown(compliance_summary(_coverage_engagement()))
    body = "\n".join(lines)
    assert "**SOC 2 (Trust Services Criteria)**" in body
    assert "**NIST CSF 2.0**" in body
    assert "Note." in body and MAPPING_NOTE in body


def test_section_builders_empty_when_nothing_maps():
    e = Engagement(name="none")
    e.add_findings([Finding(asset=_a(), title="x", category="proprietary-x")])
    assert compliance_section_html(compliance_summary(e)) == ""
    assert compliance_section_markdown(compliance_summary(e)) == []


def test_section_html_accepts_an_engagement_directly():
    # builder is self-contained: it can take an Engagement, not just a summary dict
    html = compliance_section_html(_coverage_engagement())
    assert "OWASP Top 10" in html and "GDPR Article 32" in html


# --------------------------------------------------------------------------- #
# Mapping quality / anonymization guards
# --------------------------------------------------------------------------- #
def test_added_framework_controls_are_well_formed():
    """Every added-framework reference is a recognised control id (which also keeps
    GDPR strictly within Article 32 and keeps tool/vendor names out)."""
    pats = {
        "soc2": re.compile(r"^(CC\d\.\d|A1\.\d|PI1\.\d|C1\.\d|P\d\.\d)$"),
        "hipaa": re.compile(r"^164\.3\d\d\([a-z0-9]\)(\(\d\))?(\(ii\)\([A-D]\))?$"),
        "gdpr": re.compile(r"^Art 32\(\d\)\([a-d]\)$"),
        "nist": re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$"),
    }
    for owasp_id, cols in C._OWASP_EXT.items():
        assert set(cols) == set(C.NEW_FRAMEWORKS), owasp_id
        for fw, pat in pats.items():
            assert pat.fullmatch(cols[fw]), f"{owasp_id} {fw}={cols[fw]!r}"


def test_every_base_owasp_id_has_added_framework_coverage():
    # no mapped finding can silently miss the added frameworks
    assert set(C._OWASP_EXT) == set(C._OWASP_FW)
