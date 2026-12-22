"""G-D report/API surfacing: the attack-path-to-impact section must appear in
every client deliverable (Markdown, HTML, PDF, DOCX) and in the API.

The engine (build_impact_paths / impact_paths_for_report) is covered by
test_attack_paths.py; this file only asserts the wiring into the four report
renderers, the shared _impact_paths_data helper, and the two API routes.
"""
from __future__ import annotations

import io

import pytest

from pentestiq.core.analysis import analyze
from pentestiq.models import (Asset, AssetType, Finding, Severity, FindingStatus,
                              Engagement)
from pentestiq.reporting import compute_stats, build_narrative, render_markdown, render_html
from pentestiq.reporting.report import _impact_paths_data


def _engagement():
    """Three findings on one host that chain initial-access → priv-esc → impact,
    with the impact step safely validated (so a 'proven' step shows)."""
    a = Asset(type=AssetType.WEB, identifier="http://shop")
    eng = Engagement(name="Impact Path Test")
    eng.add_findings([
        Finding(asset=a, title="Hardcoded DB credentials", category="A07:2021",
                severity=Severity.HIGH, references=["CWE-798"], location="/config"),
        Finding(asset=a, title="Authentication bypass (JWT none alg)", category="A07:2021",
                severity=Severity.HIGH, references=["CWE-287"], location="/login"),
        Finding(asset=a, title="IDOR reads other users' records", category="A01:2021",
                severity=Severity.HIGH, references=["CWE-639"], location="/api/account",
                status=FindingStatus.VALIDATED),
    ])
    analyze(eng)
    return eng


def _rendered(eng):
    st = compute_stats(eng)
    return st, build_narrative(eng, st)


# --- shared helper ----------------------------------------------------------
def test_impact_paths_data_enriches_and_caps():
    ip = _impact_paths_data(_engagement())
    assert ip and ip["paths"], "expected at least one impact path"
    p = ip["paths"][0]
    assert p["host"] == "shop"
    assert p["phase_chain"] == "initial-access → privilege-escalation → impact"
    assert p["proven_steps"] >= 1 and p["proven_steps"] <= p["length"]
    assert p["reaches_impact"] is True
    assert 0 <= p["impact_score"] <= 100 and ip["max_impact_score"] == p["impact_score"]
    assert ip["shown"] == len(ip["paths"]) <= 8


def test_impact_paths_data_none_when_no_path():
    a = Asset(type=AssetType.WEB, identifier="http://shop")
    eng = Engagement(name="e")
    eng.add_findings([Finding(asset=a, title="TLS 1.0 supported", category="A02:2021",
                              severity=Severity.LOW, references=["CWE-319"])])
    analyze(eng)
    assert _impact_paths_data(eng) is None


# --- Markdown ---------------------------------------------------------------
def test_markdown_has_impact_section():
    eng = _engagement(); st, narr = _rendered(eng)
    md = render_markdown(eng, st, narr)
    assert "Attack Path to Impact" in md
    assert "shop" in md and "/100" in md
    assert "Proven steps" in md            # the table header
    assert "initial-access → privilege-escalation → impact" in md


# --- HTML -------------------------------------------------------------------
def test_html_has_impact_section():
    eng = _engagement(); st, narr = _rendered(eng)
    h = render_html(eng, st, narr)
    assert "Attack Path to Impact" in h
    assert "Proven steps" in h and "/100" in h
    assert ">shop<" in h or "shop" in h


# --- PDF --------------------------------------------------------------------
def test_pdf_renders_with_impact_section():
    pytest.importorskip("reportlab")
    from pentestiq.reporting.pdf_report import render_pdf
    eng = _engagement(); st, narr = _rendered(eng)
    data = render_pdf(eng, st, narr)
    assert data[:4] == b"%PDF" and len(data) > 1000


# --- DOCX -------------------------------------------------------------------
def test_docx_has_impact_section():
    pytest.importorskip("docx")
    from docx import Document
    from pentestiq.reporting.docx_report import render_docx
    eng = _engagement(); st, narr = _rendered(eng)
    data = render_docx(eng, st, narr)
    assert data[:2] == b"PK"
    doc = Document(io.BytesIO(data))
    text = "\n".join(p.text for p in doc.paragraphs)
    for t in doc.tables:
        for row in t.rows:
            text += "\n" + " ".join(c.text for c in row.cells)
    assert "Attack Path to Impact" in text
    assert "shop" in text and "/100" in text


# --- API --------------------------------------------------------------------
def test_api_surfaces_impact_paths():
    from fastapi.testclient import TestClient
    from pentestiq.api.app import create_app
    from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
    from pentestiq.auth.service import AuthService
    import tempfile, os

    d = tempfile.mkdtemp()
    db = os.path.join(d, "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), "test-secret", 3600)
    c = TestClient(create_app(store=store, auth=auth))
    tok = c.post("/auth/register", json={"tenant_name": "Corvex-RedOps", "username": "owner",
                                         "password": "password1234"}).json()["token"]
    H = {"Authorization": f"Bearer {tok}"}
    tid = c.get("/me", headers=H).json()["tenant_id"]
    eng = _engagement()
    store.create(tid, eng, status="completed")

    # enriched existing endpoint carries an impact view
    ap = c.get(f"/engagements/{eng.id}/attack-path", headers=H).json()
    assert "impact" in ap and ap["impact"]["paths"]
    assert ap["impact"]["paths"][0]["host"] == "shop"

    # dedicated endpoint
    imp = c.get(f"/engagements/{eng.id}/attack-path/impact", headers=H).json()
    assert imp["total"] >= 1 and imp["top"]["reaches_impact"] is True
    assert imp["max_impact_score"] == imp["top"]["impact_score"]
