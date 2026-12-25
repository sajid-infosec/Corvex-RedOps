"""P2-13 report polish — white-label cover, remediation/retest tracking table, and
annotated evidence, across HTML, PDF and DOCX (full report), plus graceful defaults.

White-label cover fields and per-finding owners are driven by the report-config dict
passed to the renderer (``report_config=``) — no API route, no app.py. The retest
table reuses the retest-identity mechanism (workflow.retest.merge_retest), so a report
built after a retest reflects each finding's carried first_seen and lifecycle.
"""
from __future__ import annotations

import io
import struct
import zipfile
import zlib
from datetime import datetime, timezone

import pytest

from pentestiq.core.analysis import analyze
from pentestiq.models import (Asset, AssetType, Confidence, Engagement, Enforcement, Finding,
                              Scope, Severity)
from pentestiq.models.finding import Evidence
from pentestiq.reporting import (ReportBranding, build_narrative, compliance_summary, compute_stats,
                                 render_docx, render_html, render_pdf)
from pentestiq.reporting.model import EVIDENCE_LIMIT
from pentestiq.reporting.report import render_markdown
from pentestiq.workflow.retest import merge_retest


# --------------------------------------------------------------------------- helpers
def _tiny_png(path) -> str:
    """A minimal valid 1x1 PNG, so logo embedding is exercised without a binary fixture."""
    def chunk(typ, data):
        return struct.pack(">I", len(data)) + typ + data + struct.pack(">I", zlib.crc32(typ + data) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b""))
    return str(path)


def _mk(title="SQL injection in 'id'", loc="GET /x?id", sev=Severity.HIGH, evidence=None):
    return Finding(asset=Asset(type=AssetType.WEB, identifier="https://app.example.com"),
                   title=title, category="A03:2021", severity=sev, confidence=Confidence.HIGH,
                   location=loc, source_tools=["pentestiq-fuzz"], evidence=evidence or [])


def _engagement(findings):
    sc = Scope(name="Acme", authorized_by="Priya Raman, Head of Security",
               in_scope=["web=https://app.example.com"], enforcement=Enforcement.WARN)
    e = Engagement(name="Acme external assessment", scope=sc,
                   assets=[Asset(type=AssetType.WEB, identifier="https://app.example.com")])
    e.add_findings(findings)
    analyze(e)
    return e


def _ctx(e):
    st = compute_stats(e)
    return st, build_narrative(e, st), compliance_summary(e)


def _docx_text(blob: bytes) -> str:
    from docx import Document
    d = Document(io.BytesIO(blob))
    cells = [c.text for t in d.tables for r in t.rows for c in r.cells]
    return "\n".join([p.text for p in d.paragraphs] + cells)


def _docx_has_image(blob: bytes) -> bool:
    return any(n.startswith("word/media/") for n in zipfile.ZipFile(io.BytesIO(blob)).namelist())


# ------------------------------------------------------------------- white-label cover
def test_white_label_cover_carries_logo_client_and_classification(tmp_path):
    logo = _tiny_png(tmp_path / "brand.png")
    e = _engagement([_mk()])
    st, nar, comp = _ctx(e)
    rc = {"client": "Globex Industries", "classification": "SECRET — Internal use only",
          "logo_path": logo}

    html = render_html(e, st, nar, ReportBranding(company_name="Corvex-RedOps"), comp, report_config=rc)
    assert "Globex Industries" in html
    assert "SECRET — Internal use only" in html
    assert "data:image/png;base64," in html          # logo embedded self-contained

    pdf = render_pdf(e, st, nar, None, comp, report_config=rc)
    assert pdf[:4] == b"%PDF"                          # logo path consumed, no crash

    docx = render_docx(e, st, nar, None, comp, report_config=rc)
    assert docx[:2] == b"PK" and _docx_has_image(docx)  # logo is a real media part
    assert "Globex Industries" in _docx_text(docx)
    assert "SECRET — Internal use only" in _docx_text(docx)


def test_cover_renders_clean_default_without_branding():
    """No report-config and default branding -> a clean default cover, no crash, no
    placeholder logo, and the default classification banner."""
    e = _engagement([_mk()])
    st, nar, comp = _ctx(e)

    html = render_html(e, st, nar, None, comp)
    assert "CONFIDENTIAL — Restricted Distribution" in html
    # cover carries no embedded image when no logo supplied
    cover = html.split('class="cover"', 1)[1].split("</section>", 1)[0]
    assert "data:image" not in cover and "<img" not in cover
    assert render_pdf(e, st, nar, None, comp)[:4] == b"%PDF"
    assert render_docx(e, st, nar, None, comp)[:2] == b"PK"


def test_logo_rejected_when_not_an_image_file(tmp_path):
    """A non-image path (or missing file) never gets embedded and never crashes."""
    bogus = tmp_path / "secrets.txt"
    bogus.write_text("not an image")
    e = _engagement([_mk()])
    st, nar, comp = _ctx(e)
    for lp in (str(bogus), "/no/such/file.png"):
        html = render_html(e, st, nar, None, comp, report_config={"logo_path": lp})
        cover = html.split('class="cover"', 1)[1].split("</section>", 1)[0]
        assert "data:image" not in cover and "<img" not in cover
        assert render_docx(e, st, nar, None, comp, report_config={"logo_path": lp})[:2] == b"PK"


# ------------------------------------------------------- remediation / retest tracking
def _two_run_merge():
    """Run 1 finds SQLi + XSS; run 2 (two months later) SQLi persists, XSS is fixed,
    IDOR is new. Returns the merged findings the report model reads."""
    t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 3, 1, tzinfo=timezone.utc)
    a, b = _mk("SQL injection in 'id'", "/a"), _mk("Reflected XSS", "/b")
    for f in (a, b):
        f.first_seen = f.last_seen = t1
    merged, counts = merge_retest([a, b], [_mk("SQL injection in 'id'", "/a"), _mk("IDOR on /orders", "/c")],
                                  when=t2)
    return merged, counts, a.dedup_key


def test_retest_table_present_and_reflects_identity_across_runs():
    merged, counts, sqli_key = _two_run_merge()
    assert counts == {"new": 1, "persisting": 1, "fixed": 1}
    e = _engagement([])          # build a clean engagement, then attach merged findings
    e.findings = merged
    st, nar, comp = _ctx(e)
    # owner driven by report-config, keyed by the stable dedup_key (survives retest)
    rc = {"owners": {sqli_key: "Alice (AppSec)"}}

    html = render_html(e, st, nar, None, comp, report_config=rc)
    seg = html.split("Remediation &amp; retest tracking", 1)[1]
    seg = seg.split("</table>", 1)[0]
    # lifecycle across runs
    assert "Persisting" in seg and "Fixed" in seg and "New" in seg
    # the persisting finding kept its original first_seen while last_seen advanced
    assert "2026-01-01" in seg and "2026-03-01" in seg
    # owner from config, and the default for everything else
    assert "Alice (AppSec)" in seg and "Unassigned" in seg
    assert "tracked across runs" in html

    # same table survives into PDF, DOCX and Markdown
    assert render_pdf(e, st, nar, None, comp, report_config=rc)[:4] == b"%PDF"
    dtxt = _docx_text(render_docx(e, st, nar, None, comp, report_config=rc))
    assert "Remediation & retest tracking" in dtxt and "Alice (AppSec)" in dtxt and "Persisting" in dtxt
    md = render_markdown(e, st, nar, None, comp, report_config=rc)
    assert "Remediation & retest tracking" in md and "| Owner |" in md and "Alice (AppSec)" in md


def test_retest_table_defaults_owner_and_status_without_config():
    """Fresh scan, no owners config: every finding still gets a row with a sensible
    default owner and an open status — graceful, not blank."""
    e = _engagement([_mk()])
    st, nar, comp = _ctx(e)
    html = render_html(e, st, nar, None, comp)
    seg = html.split("Remediation &amp; retest tracking", 1)[1].split("</table>", 1)[0]
    assert "Unassigned" in seg and "Open" in seg


# ----------------------------------------------------------------- annotated evidence
_HOSTILE = "<script>alert(1)</script> & <b>x"


def test_evidence_is_labelled_truncated_and_escaped():
    # hostile evidence first, a long transcript second (the long one is the
    # evidence block we assert truncation on)
    ev = [Evidence(type="poc", ref="GET /x?id=1'--", description=_HOSTILE),
          Evidence(type="http", ref="q", description="A" * (EVIDENCE_LIMIT + 500))]
    e = _engagement([_mk(evidence=ev)])
    st, nar, comp = _ctx(e)

    html = render_html(e, st, nar, None, comp)
    # typed, human labels (not raw evidence 'type' keys)
    assert "Proof of concept" in html and "HTTP evidence" in html
    # hostile evidence is escaped, never live markup
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    # long evidence is truncated with an explicit marker, and the full blob never ships
    assert "[evidence truncated]" in html
    assert "A" * (EVIDENCE_LIMIT + 1) not in html

    # PDF and DOCX render the same hostile + long evidence without crashing
    assert render_pdf(e, st, nar, None, comp)[:4] == b"%PDF"
    dtxt = _docx_text(render_docx(e, st, nar, None, comp))
    assert "Proof of concept" in dtxt and "[evidence truncated]" in dtxt


# ------------------------------------------------------------------- graceful degrade
def test_zero_findings_renders_every_format_without_a_retest_table():
    e = _engagement([])
    st, nar, comp = _ctx(e)
    html = render_html(e, st, nar, None, comp)
    assert "Vulnerability Assessment" in html
    # no findings -> no retest table (and nothing crashes)
    assert "Remediation &amp; retest tracking" not in html
    assert render_pdf(e, st, nar, None, comp)[:4] == b"%PDF"
    assert render_docx(e, st, nar, None, comp)[:2] == b"PK"
    md = render_markdown(e, st, nar, None, comp)
    assert "Remediation & retest tracking" not in md
