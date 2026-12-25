"""Reports, the console and the coverage view use the OWASP Top 10 2025 (Dec 2026).

Findings keep their 2021 tag, because the category is part of a finding's identity:
rewriting it would make every retest after an upgrade report the old findings as
fixed and the same issues as new. The 2025 category is worked out when shown.
"""
from __future__ import annotations

import re
from pathlib import Path

from pentestiq.checks import owasp as O
from pentestiq.checks.owasp_catalog import CATALOG, STANDARDS, SLUG_TO_OWASP, coverage_summary
from pentestiq.models import Asset, AssetType, Finding, Severity

ROOT = Path(__file__).resolve().parents[1]
_A = Asset(type=AssetType.WEB, identifier="https://shop.example")


def _f(category, refs=(), **kw):
    return Finding(asset=_A, title="x", category=category, references=list(refs), **kw)


def test_the_ten_2025_categories_in_order():
    assert [c.title for c in O.OWASP_WEB_2025.values()] == [
        "Broken Access Control", "Security Misconfiguration", "Software Supply Chain Failures",
        "Cryptographic Failures", "Injection", "Insecure Design", "Authentication Failures",
        "Software or Data Integrity Failures", "Security Logging and Alerting Failures",
        "Mishandling of Exceptional Conditions"]


def test_every_2021_category_has_a_2025_home():
    assert set(O.FROM_2021) == set(O.OWASP_WEB_2021)
    assert set(O.FROM_2021.values()) <= set(O.OWASP_WEB_2025)
    assert O.normalize("A10:2021") == "A01:2025"          # SSRF folded into access control
    assert O.normalize("A06:2021") == "A03:2025"          # components -> supply chain
    assert O.normalize("A03:2021") == "A05:2025"
    assert O.normalize("A05") == "A02:2025"               # bare ids were stored as 2021
    assert O.normalize("A07:2025") == "A07:2025"
    assert O.normalize("api1:2023") == "API1:2023"
    assert O.normalize("open-port") is None and O.normalize(None) is None


def test_owasp_cwe_lists_place_a_finding():
    assert O.CWE_TO_2025["209"] == "A10:2025" and O.CWE_TO_2025["918"] == "A01:2025"
    assert O.CWE_TO_2025["1104"] == "A03:2025" and O.CWE_TO_2025["611"] == "A02:2025"
    assert len(O.CWE_TO_2025) == sum(len(v.split()) for v in O._CWE_LISTS_2025.values())   # no CWE in two lists
    assert O.normalize("CWE-89") == "A05:2025"
    # a verbose-error finding tagged A05:2021 with CWE-209 belongs to A10:2025
    assert O.for_finding(_f("A05:2021", ["https://cwe.mitre.org/data/definitions/209.html"])) == "A10:2025"
    assert O.for_finding(_f("A05:2021")) == "A02:2025"
    # API categories are never re-homed by a CWE
    assert O.for_finding(_f("API1:2023", ["CWE-89"])) == "API1:2023"


def test_showing_the_2025_category_does_not_change_a_findings_identity():
    f = _f("A03:2021")
    key = f.dedup_key
    O.for_finding(f)
    from pentestiq.reporting.compliance import map_finding
    map_finding(f)
    assert f.category == "A03:2021" and f.dedup_key == key


def test_coverage_report_and_catalogue_use_2025():
    cov = O.coverage_report([_f("A03:2021", severity=Severity.HIGH),
                             _f("A05:2021", ["CWE-209"], severity=Severity.LOW)])
    assert set(cov) == {"web-2025", "api-2023"}
    by = {c["id"]: c for c in cov["web-2025"]}
    assert by["A05:2025"]["findings"] == 1 and by["A05:2025"]["max_severity"] == "high"
    assert by["A10:2025"]["findings"] == 1
    assert "web-2025" in STANDARDS and "web-2021" not in STANDARDS
    web = [row for row in CATALOG if row[0] == "web-2025"]
    assert web and {r[1] for r in web} <= set(O.OWASP_WEB_2025)
    assert {r[1] for r in web} == set(O.OWASP_WEB_2025)       # every 2025 category has a test
    assert not any(r[0] == "web-2021" for r in CATALOG)
    assert set(SLUG_TO_OWASP.values()) <= set(O.OWASP_WEB_2025) | set(O.OWASP_API_2023) | {
        v for v in SLUG_TO_OWASP.values() if v.startswith("MASVS")}
    assert coverage_summary()["standards"][0]["version"] == "2025"


def test_no_engine_names_in_the_coverage_catalogue():
    detectors = " ".join(row[4] for row in CATALOG).lower()
    assert "nuclei" not in detectors


def test_compliance_uses_pci_dss_401_and_iso_27001_2022_numbers():
    from pentestiq.reporting import compliance as C
    rows = list(C.CWE_MAP.values()) + list(C.CATEGORY_MAP.values()) + list(C._OWASP_FW.values())
    iso_2022 = {"5": 37, "6": 8, "7": 14, "8": 34}            # Annex A themes and their control counts
    for r in rows:
        assert re.fullmatch(r"\d{1,2}\.\d\.\d{1,2}", r["pci"]), r["pci"]   # v4 numbering, e.g. 6.2.4
        m = re.fullmatch(r"A\.([5-8])\.(\d{1,2})", r["iso"])
        assert m and 1 <= int(m.group(2)) <= iso_2022[m.group(1)], r["iso"]
    assert set(C._OWASP_FW) == set(O.OWASP_WEB_2025) | set(O.OWASP_API_2023)
    m = C.map_finding(_f("A03:2021"))
    assert m["owasp"] == "A05:2025 — Injection" and m["pci"] == "6.2.4" and m["iso"] == "A.8.28"


def test_reports_name_the_editions():
    from pentestiq.reporting import knowledge as K
    assert K.owasp_of(_f("A10:2021")) == ("A01:2025", "Broken Access Control")
    assert K.owasp_of(_f("open-port")) is None
    # framework edition labels are data-driven from compliance.py (single source);
    # the renderers iterate them, so include it in the source set.
    src = "".join((ROOT / "pentestiq/reporting" / n).read_text(encoding="utf-8")
                  for n in ("report.py", "pdf_report.py", "docx_report.py", "compliance.py"))
    assert "OWASP Top 10 (2025) Reference" in src and "(2021) Reference" not in src
    assert '"PCI DSS 4.0.1"' in src and '"ISO/IEC 27001:2022"' in src
    assert "OWASP Top 10 (2025) + OWASP API Security Top 10 (2023)" in (ROOT / "pentestiq/reporting/model.py").read_text(encoding="utf-8")


def test_tickets_show_the_2025_category():
    from pentestiq.workflow.tickets import _describe
    assert "OWASP: A05:2025 Injection" in _describe(_f("A03:2021"))
    assert "Category: open-port" in _describe(_f("open-port"))


def test_console_mirrors_the_python_mapping():
    html = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
    slug = re.search(r"const _OWASPMAP=\{(.*?)\};", html).group(1)
    pairs = dict(re.findall(r'"?([\w-]+)"?:"([^"]+)"', slug))
    assert pairs == SLUG_TO_OWASP
    ow21 = dict(re.findall(r'(A\d\d):"(A\d\d)"', re.search(r"const _OW21=\{(.*?)\};", html).group(1)))
    assert {f"{k}:2021": f"{v}:2025" for k, v in ow21.items()} == O.FROM_2021
    lists = dict(re.findall(r'(A\d\d):"([\d ]+)"', re.search(r"const _CWE25=\(\(\)=>\{const L=\{(.*?)\}", html).group(1)))
    assert {f"{k}:2025": v for k, v in lists.items()} == O._CWE_LISTS_2025
    assert 'cov["web-2025"]' in html and "Top 10 (2021)" not in html
