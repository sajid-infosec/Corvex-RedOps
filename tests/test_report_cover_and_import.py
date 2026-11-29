"""Report covers name the client, never the vendor, as "Prepared for"; a native finding that fails
validation keeps its nested asset; the console names no third-party service in its hints."""
import json
from pathlib import Path

from pentestiq.core.analysis import analyze
from pentestiq.ingest import import_findings
from pentestiq.models import Asset, AssetType, Engagement, Finding, Severity
from pentestiq.reporting import ReportBranding, build_narrative, compute_stats, render_html

ROOT = Path(__file__).resolve().parents[1]


def _report(authorized_by):
    eng = Engagement(name="Acme Corp external assessment")
    eng.scope.authorized_by = authorized_by
    eng.add_findings([Finding(asset=Asset(type=AssetType.WEB, identifier="https://shop.acme.example"),
                              title="Missing HSTS header", category="CWE-319", severity=Severity.LOW)])
    analyze(eng)
    st = compute_stats(eng)
    return render_html(eng, st, build_narrative(eng, st), ReportBranding(company_name="Corvex-RedOps"))


def test_prepared_for_names_the_client():
    assert "Jane Doe, CISO, Acme Corp" in _report("Jane Doe, CISO, Acme Corp")


def test_prepared_for_without_an_authoriser_says_so_instead_of_naming_the_vendor():
    html = _report(None)
    i = html.index("Prepared For")
    assert "Not recorded" in html[i:i + 400]
    assert "Corvex-RedOps" not in html[i:i + 200]


def test_native_finding_with_an_unknown_asset_type_keeps_its_asset():
    row = {"asset": {"type": "code", "identifier": "git.acme.example/acme/storefront", "label": "Storefront"},
           "title": "Cloud access key committed to source", "severity": "high"}
    res = import_findings(json.dumps({"findings": [row]}).encode(), filename="x.json", prioritize=False)
    f = res.findings[0]
    assert f.asset.identifier == "git.acme.example/acme/storefront"
    assert f.asset.label == "Storefront"
    assert "{" not in f.asset.identifier


def test_native_finding_with_a_url_asset_falls_back_to_web():
    row = {"asset": {"type": "nonsense", "identifier": "https://portal.acme.example"}, "title": "Missing header"}
    res = import_findings(json.dumps([row]).encode(), filename="x.json", prioritize=False)
    assert res.findings[0].asset.type == AssetType.WEB
    assert res.findings[0].asset.identifier == "https://portal.acme.example"


def test_console_hints_name_no_third_party_service():
    html = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
    assert "crt.sh" not in html
    assert "certificate-transparency logs and live probing" in html


def test_prepared_by_is_the_testing_team_even_with_an_authoriser():
    html = _report("Jane Doe, CISO, Acme Corp")
    i = html.index("Prepared By")
    assert "Corvex-RedOps — Security Team" in html[i:i + 300]
    assert "Authorised by Jane Doe" not in html


def test_a_bare_cwe_category_is_not_labelled_owasp():
    eng = Engagement(name="x")
    eng.add_findings([Finding(asset=Asset(type=AssetType.HOST, identifier="dc01.corp.acme.example"),
                              title="SMB signing not required", category="CWE-300", severity=Severity.MEDIUM)])
    analyze(eng)
    st = compute_stats(eng)
    html = render_html(eng, st, build_narrative(eng, st), ReportBranding(company_name="Corvex-RedOps"))
    assert "OWASP CWE-300" not in html
