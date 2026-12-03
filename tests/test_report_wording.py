"""Client reports: plain wording and readable PDF tables (3 Dec 2026).

The reports carried the same habits testers flagged in the console: lines joined with middle dots
("Prepared by X · date · classification", "Critical 2 · High 3"), tracked capital labels
("SECTION · 1", "PREPARED FOR", "EXECUTIVE BRIEFING") and a third-party database name in exploit
references. The PDF also had real bugs: each finding's attribute table painted its first row as a
navy header (the endpoint dark on navy) and its labels white on white, the request evidence was
light grey on white, the severity badge was too narrow for "Informational", and the executive
pie chart showed bare numbers. The Word cover printed the classification in white.
"""
from __future__ import annotations

import io
import re
from pathlib import Path

from pentestiq.core.analysis import analyze
from pentestiq.models import Asset, AssetType, Confidence, Engagement, Enforcement, Finding, Scope, Severity
from pentestiq.reporting import (build_narrative, compliance_summary, compute_stats, render_docx, render_exec_docx,
                                 render_exec_html, render_html)
from pentestiq.reporting.report import render_exec_markdown, render_markdown

ROOT = Path(__file__).resolve().parents[1]
REP = ROOT / "pentestiq/reporting"


def _eng():
    sc = Scope(name="Acme", authorized_by="Priya Raman, Head of Security", in_scope=["web=https://app.example.com"],
               enforcement=Enforcement.WARN)
    a = Asset(type=AssetType.WEB, identifier="https://app.example.com")
    fs = [Finding(asset=a, title="SQL injection in 'id'", category="A03:2021", severity=Severity.CRITICAL,
                  confidence=Confidence.HIGH, location="GET /x?id", source_tools=["pentestiq-fuzz"], correlation_id="c1"),
          Finding(asset=a, title="Object-level authorisation missing", category="API1:2023", severity=Severity.HIGH,
                  source_tools=["pentestiq-checks"], correlation_id="c1"),
          Finding(asset=a, title="Server version disclosed", category="A05:2021", severity=Severity.INFO,
                  source_tools=["pentestiq-checks"])]
    e = Engagement(name="Acme", scope=sc, assets=[a]); e.add_findings(fs); analyze(e); return e


def _all(e):
    st = compute_stats(e); nar = build_narrative(e, st); comp = compliance_summary(e)
    out = {"html": render_html(e, st, nar, None, comp), "exec_html": render_exec_html(e, st, nar, None, comp),
           "md": render_markdown(e, st, nar, None, comp), "exec_md": render_exec_markdown(e, st, nar, None, comp)}
    from docx import Document
    for k, fn in (("docx", render_docx), ("exec_docx", render_exec_docx)):
        d = Document(io.BytesIO(fn(e, st, nar, None, comp)))
        cells = [c.text for t in d.tables for r in t.rows for c in r.cells]
        out[k] = "\n".join([p.text for p in d.paragraphs] + cells)
    return out


def test_no_middle_dot_separators_in_any_report():
    for kind, text in _all(_eng()).items():
        body = re.sub(r"<style>.*?</style>", "", text, flags=re.S) if "html" in kind else text
        hits = [m.start() for m in re.finditer(r" · |&nbsp;·&nbsp;", body)]
        assert not hits, (kind, [body[max(0, i - 50):i + 30] for i in hits[:3]])
    for f in ("report.py", "pdf_report.py", "docx_report.py"):
        src = (REP / f).read_text(encoding="utf-8")
        assert not re.findall(r'["\'][^"\'\n]*? · [^"\'\n]*?["\']', src), f


def test_no_tracked_capital_labels():
    out = _all(_eng())
    css = re.search(r"<style>(.*?)</style>", out["html"], re.S).group(1)
    assert "text-transform:uppercase" not in css and "letter-spacing:.1" not in css
    for kind in ("html", "exec_html", "docx", "exec_docx"):
        for word in ("CYBERSECURITY", "EXECUTIVE BRIEFING", "PREPARED FOR", "SECTION 1", "[CRITICAL]", "CRITICAL RISK"):
            assert word not in out[kind], (kind, word)
    for f in ("pdf_report.py", "docx_report.py"):
        src = (REP / f).read_text(encoding="utf-8")
        assert "SECTION ·" not in src and "APPENDIX ·" not in src and "label.upper()" not in src, f
        assert 'sev_label"].upper()' not in src and "sev_label'].upper()" not in src, f


def test_counts_read_as_a_phrase():
    from pentestiq.reporting.report import _counts_text
    assert _counts_text({"critical": 2, "high": 1, "info": 1}) == "2 critical, 1 high and 1 informational"
    assert _counts_text({"low": 3}) == "3 low" and _counts_text({}) == "none"
    out = _all(_eng())
    assert "1 critical, 1 high and 1 informational" in out["html"] and "1 critical, 1 high and 1 informational" in out["md"]


def test_exploit_sources_are_named_plainly():
    from pentestiq.intel.exploit_intel import ExploitIntel
    src = (ROOT / "pentestiq/intel/exploit_intel.py").read_text(encoding="utf-8")
    assert 'sources.append("public exploit database")' in src and 'sources.append("Exploit-DB")' not in src
    assert "Exploit-DB" not in (REP / "report.py").read_text(encoding="utf-8").split("def _intel_sections", 1)[1].split("def render_markdown", 1)[0]
    assert ExploitIntel is not None


def test_pdf_finding_tables_and_evidence_are_readable():
    src = (REP / "pdf_report.py").read_text(encoding="utf-8")
    meta = src.split("meta_tbl = Table([", 1)[1].split("blk.append(meta_tbl)", 1)[0]
    assert '"cellk"' in meta and '"cellb"' not in meta and "_kv_table_style()" in meta
    code = src.split('"code": ParagraphStyle(', 1)[1].split('"cell":', 1)[0]
    assert 'textColor=colors.HexColor("#1f2733")' in code and "#d6e2f5" not in code
    assert "colWidths=[84]" in src and "label.upper()" not in src
    assert 'pie.labels = [f"{names[i]} {v}"' in src and 'labelTextFormat = "%d"' in src


def test_word_cover_classification_is_visible():
    src = (REP / "docx_report.py").read_text(encoding="utf-8")
    cover = src.split("cls = doc.add_paragraph()", 1)[1].split("title = doc.add_heading", 1)[0]
    assert "RGBColor(255, 255, 255)" not in cover
