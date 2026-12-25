"""P2-13 reporting: the PDF technical report and the DOCX report must render EVERY
compliance framework the data layer maps (not just the first few), carry a
per-framework coverage summary, and keep the "these are approximate crosswalks —
have a compliance professional review them" caveat. The executive summary must
also carry a compliance-coverage visual (reportlab/SVG chart where available,
a clean text/table fallback otherwise), and everything must degrade gracefully
when nothing maps or there are no findings at all.

The suite has no PDF text-extraction dependency (and none may be added), so this
module decodes reportlab's own content streams with the standard library only
(ASCII85 + zlib) and reconstructs the drawn text — enough to assert that a label
or phrase was rendered on the page.
"""
from __future__ import annotations

import base64
import io
import re
import zlib

from docx import Document

from pentestiq.core.analysis import analyze
from pentestiq.models import (Asset, AssetType, Confidence, Engagement, Enforcement,
                              Finding, Scope, Severity)
from pentestiq.reporting import (build_narrative, compliance_summary, compute_stats,
                                 render_docx, render_exec_docx, render_exec_html,
                                 render_exec_pdf, render_html, render_pdf)
from pentestiq.reporting.report import render_exec_markdown, render_markdown
from pentestiq.reporting.charts import coverage_rollup, text_bar
from pentestiq.reporting.compliance import FRAMEWORK_LABELS, MAPPING_NOTE

ALL_LABELS = list(FRAMEWORK_LABELS.values())          # the 8 framework names
CAVEAT_PHRASE = "qualified compliance professional"    # a distinctive slice of MAPPING_NOTE
BAR_GLYPH = "\u2588"                                    # text_bar fill block


# --------------------------------------------------------------------------- helpers
def extract_pdf_text(pdf: bytes) -> str:
    """Reconstruct drawn text from a reportlab PDF using only the stdlib.

    reportlab streams are ASCII85-then-Flate; text is shown with ``(...) Tj`` runs.
    Runs on one line are concatenated (so ``MITRE ATT&CK``, which reportlab emits as
    three runs around the ``&``, rejoins); a space is inserted at line/positioning
    operators so word-level phrases stay separated.
    """
    chunks: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        raw = m.group(1).strip().rstrip(b"\r\n")
        if raw.endswith(b"~>"):
            raw = raw[:-2]
        data = None
        try:
            data = zlib.decompress(base64.a85decode(raw, adobe=False))
        except Exception:
            try:
                data = zlib.decompress(raw)
            except Exception:
                continue
        parts: list[str] = []
        for tm in re.finditer(rb"\((?:\\.|[^\\()])*\)|T\*|\bT[dDmL]\b|\bBT\b|\bET\b", data):
            g = tm.group(0)
            if g.startswith(b"("):
                parts.append(re.sub(rb"\\([()\\])", rb"\1", g[1:-1]).decode("latin-1", "replace"))
            else:
                parts.append(" ")
        chunks.append("".join(parts))
    return re.sub(r"[ \t]+", " ", " ".join(chunks))


def docx_text(blob: bytes) -> str:
    d = Document(io.BytesIO(blob))
    cells = [c.text for t in d.tables for r in t.rows for c in r.cells]
    return "\n".join([p.text for p in d.paragraphs] + cells)


def _bundle(e):
    st = compute_stats(e)
    nar = build_narrative(e, st)
    comp = compliance_summary(e)
    return st, nar, comp


def _multi_framework_eng():
    """An engagement whose findings exercise every framework column."""
    sc = Scope(name="Acme", authorized_by="Priya Raman, Head of Security",
               in_scope=["web=https://app.example.com"], enforcement=Enforcement.WARN)
    a = Asset(type=AssetType.WEB, identifier="https://app.example.com")
    fs = [
        Finding(asset=a, title="SQL injection in 'id'", category="CWE-89", severity=Severity.CRITICAL,
                confidence=Confidence.HIGH, location="GET /x?id", source_tools=["pentestiq-fuzz"]),
        Finding(asset=a, title="Reflected XSS", category="A03:2021", severity=Severity.HIGH,
                source_tools=["pentestiq-fuzz"]),
        Finding(asset=a, title="Object-level authorisation missing", category="API1:2023",
                severity=Severity.HIGH, source_tools=["pentestiq-checks"]),
        Finding(asset=a, title="Weak TLS configuration", category="weak-tls", severity=Severity.MEDIUM,
                source_tools=["pentestiq-checks"]),
        Finding(asset=a, title="Server version disclosed", category="A05:2021", severity=Severity.INFO,
                source_tools=["pentestiq-checks"]),
        Finding(asset=a, title="Uncategorised observation", category="noise-xyz", severity=Severity.LOW,
                source_tools=["pentestiq-checks"]),
    ]
    e = Engagement(name="Acme", scope=sc, assets=[a])
    e.add_findings(fs)
    analyze(e)
    return e


# --------------------------------------------------------------------------- task 1: PDF
def test_pdf_renders_all_eight_frameworks_with_coverage_and_caveat():
    e = _multi_framework_eng()
    st, nar, comp = _bundle(e)
    assert comp["mapped"] >= 4 and len(coverage_rollup(comp)) == 8
    pdf = render_pdf(e, st, nar, None, comp)
    assert pdf[:5] == b"%PDF-"
    text = extract_pdf_text(pdf)
    missing = [lbl for lbl in ALL_LABELS if lbl not in text]
    assert not missing, f"framework labels missing from PDF: {missing}"
    # per-framework coverage summary + the review caveat both survive into the PDF
    assert "Coverage by framework" in text and "Controls implicated" in text
    assert CAVEAT_PHRASE in text


# --------------------------------------------------------------------------- task 1: DOCX
def test_docx_renders_all_eight_frameworks_with_coverage_and_caveat():
    e = _multi_framework_eng()
    st, nar, comp = _bundle(e)
    docx = render_docx(e, st, nar, None, comp)
    assert docx[:2] == b"PK"
    text = docx_text(docx)
    missing = [lbl for lbl in ALL_LABELS if lbl not in text]
    assert not missing, f"framework labels missing from DOCX: {missing}"
    assert "Coverage by framework" in text and "Controls implicated" in text
    assert CAVEAT_PHRASE in text


def test_caveat_text_matches_mapping_note():
    # the rendered caveat is the data layer's MAPPING_NOTE, not a paraphrase
    assert CAVEAT_PHRASE in MAPPING_NOTE
    e = _multi_framework_eng()
    st, nar, comp = _bundle(e)
    assert MAPPING_NOTE in docx_text(render_docx(e, st, nar, None, comp))


# --------------------------------------------------------------------------- task 2: exec visual
def test_exec_summary_carries_compliance_coverage_visual_every_format():
    e = _multi_framework_eng()
    st, nar, comp = _bundle(e)

    # PDF exec: reportlab chart section heading + the pre-existing severity pie
    epdf = render_exec_pdf(e, st, nar, None, comp)
    assert epdf[:5] == b"%PDF-"
    etext = extract_pdf_text(epdf)
    assert "Compliance framework coverage" in etext
    assert "Findings by severity" in etext            # existing severity-distribution chart intact

    # HTML exec: inline-SVG compliance chart + the pre-existing severity donut
    ehtml = render_exec_html(e, st, nar, None, comp)
    assert 'aria-label="Compliance framework coverage"' in ehtml
    assert 'aria-label="Findings by severity"' in ehtml

    # DOCX exec: text/table fallback (no offline chart primitive) with a bar column
    edocx = docx_text(render_exec_docx(e, st, nar, None, comp))
    assert "Compliance framework coverage" in edocx and BAR_GLYPH in edocx
    assert any(lbl in edocx for lbl in ALL_LABELS)

    # Markdown exec: text/table fallback
    emd = render_exec_markdown(e, st, nar, None, comp)
    assert "Compliance framework coverage" in emd and BAR_GLYPH in emd


def test_text_bar_fallback_is_proportional_and_separator_free():
    assert text_bar(5, 5) == BAR_GLYPH * 12
    assert text_bar(0, 5) == "\u2591" * 12
    bar = text_bar(2, 8, width=8)
    assert len(bar) == 8 and " \u00b7 " not in bar      # never introduces a middle-dot separator


# --------------------------------------------------------------------------- mapping untouched
def test_compliance_mapping_semantics_unchanged():
    # guards that rendering more of the data did not alter what maps to what
    e = _multi_framework_eng()
    comp = compliance_summary(e)
    assert "A05:2025 — Injection" in comp["frameworks"]["owasp"]


# --------------------------------------------------------------------------- graceful
def _empty_eng():
    sc = Scope(name="Empty", authorized_by="CISO", in_scope=["web=https://x.example.com"],
               enforcement=Enforcement.WARN)
    e = Engagement(name="Empty", scope=sc)
    analyze(e)
    return e


def test_graceful_with_zero_findings_no_crash_and_no_empty_compliance_section():
    e = _empty_eng()
    st, nar, comp = _bundle(e)
    assert comp["mapped"] == 0 and coverage_rollup(comp) == []

    pdf = render_pdf(e, st, nar, None, comp)
    epdf = render_exec_pdf(e, st, nar, None, comp)
    docx = render_docx(e, st, nar, None, comp)
    edocx = render_exec_docx(e, st, nar, None, comp)
    assert pdf[:5] == b"%PDF-" and epdf[:5] == b"%PDF-"
    assert docx[:2] == b"PK" and edocx[:2] == b"PK"
    # html/markdown still render
    assert "<html" in render_html(e, st, nar, None, comp)
    assert render_markdown(e, st, nar, None, comp).startswith("#")

    # with nothing mapped, the compliance section is suppressed rather than emitted empty
    assert "Compliance Framework Mapping" not in docx_text(docx)


def test_graceful_with_findings_but_none_mapped():
    sc = Scope(name="Unmapped", authorized_by="CISO", in_scope=["web=https://x.example.com"],
               enforcement=Enforcement.WARN)
    a = Asset(type=AssetType.WEB, identifier="https://x.example.com")
    e = Engagement(name="Unmapped", scope=sc, assets=[a])
    e.add_findings([Finding(asset=a, title="Odd", category="totally-unknown-xyz",
                            severity=Severity.LOW, source_tools=["pentestiq-checks"])])
    analyze(e)
    st, nar, comp = _bundle(e)
    assert comp["mapped"] == 0 and comp["total"] == 1
    pdf = render_pdf(e, st, nar, None, comp)
    docx = render_docx(e, st, nar, None, comp)
    assert pdf[:5] == b"%PDF-" and docx[:2] == b"PK"
    assert "Compliance Framework Mapping" not in docx_text(docx)
