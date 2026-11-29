"""Finding text comes from scanned targets: the PDF reports must treat it as text, not markup.

QA 29 Nov 2026: a confirmed reflected-XSS finding (its description quotes the payload) made
the full PDF report fail with HTTP 500, and sections that hit the same error were silently left out.
"""
from pentestiq.models import Engagement, Scope, Asset, AssetType, Finding, Severity, Confidence, Enforcement
from pentestiq.models.finding import Evidence
from pentestiq.core.analysis import analyze
from pentestiq.reporting import compute_stats, build_narrative, compliance_summary, render_exec_pdf, render_pdf

HOSTILE = '<script>alert(1)</script> & <b>unclosed <font size=200> <img src="/etc/passwd"/>'


def _eng():
    sc = Scope(name="Acme <&>", authorized_by="CISO", in_scope=["web=https://app.example.com/?a=<x>"],
               enforcement=Enforcement.WARN)
    a = Asset(type=AssetType.WEB, identifier="https://app.example.com/<x>")
    fs = [Finding(asset=a, title="Reflected XSS in 'q': " + HOSTILE, category="A03:2021",
                  severity=Severity.HIGH, confidence=Confidence.HIGH, location="GET https://app.example.com/search [q]",
                  description="Payload " + HOSTILE + " was reflected unencoded.", remediation="Encode <output> & validate",
                  evidence=[Evidence(type="http", ref="q", description="<svg onload=alert(1)>")],
                  references=["<ref>"], source_tools=["pentestiq-fuzz"]),
          Finding(asset=Asset(type=AssetType.CLOUD, identifier="arn:aws:s3:::<bucket>"),
                  title="Public bucket <" + HOSTILE, category="CIS 2.1.1", severity=Severity.CRITICAL,
                  source_tools=["cloudsec"])]
    e = Engagement(name="Acme <&>", scope=sc, assets=[a]); e.add_findings(fs); analyze(e); return e


def test_pdf_reports_render_hostile_finding_text():
    e = _eng(); st = compute_stats(e); nar = build_narrative(e, st); comp = compliance_summary(e)
    assert render_pdf(e, st, nar, None, comp).startswith(b"%PDF")
    assert render_exec_pdf(e, st, nar, None, comp).startswith(b"%PDF")
