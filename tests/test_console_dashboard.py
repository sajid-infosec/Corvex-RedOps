"""Executive risk dashboard (premium console UX, Dec 2026).

A leadership view reachable from the sidebar: one exposure score with a band, the
severity breakdown, a short-term trend, the top exposures and risk by engagement.
It is computed from /findings alone (no new backend route) and degrades gracefully
when the workspace has no findings yet.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def _section(view):
    m = re.search(r'<section class="view(?: on)?" id="v-%s">(.*?)</section>' % view, HTML, re.S)
    assert m, f"no v-{view} section"
    return m.group(1)


def test_the_sidebar_opens_an_executive_risk_page():
    assert 'data-view="exec" onclick="showView(\'exec\')"' in HTML
    assert re.search(r'VTITLE=\{[^}]*exec:"Executive risk"', SCRIPT)
    assert 'if(v==="exec")loadExec()' in _function("showView")


def test_the_page_shows_a_score_severity_trend_top_and_engagements():
    page = _section("exec")
    for i in ("ex_title", "ex_score", "ex_sev", "ex_trend", "ex_top", "ex_engs"):
        assert f'id="{i}"' in page, i


def test_it_computes_from_findings_with_no_new_route():
    load = _function("loadExec")
    assert 'api("/findings")' in load and "renderExec(" in load
    assert "exRiskScore(" in SCRIPT and "exBand(" in SCRIPT


def test_the_score_is_bounded_and_weighted_by_severity_proof_and_kev():
    score = _function("exRiskScore")
    assert "by_severity" in score and "kev" in score and "proven" in score
    assert "Math.min(100" in score and "Math.max(0" in score
    band = _function("exBand")
    for word in ("Critical", "High", "Elevated", "Moderate", "Low"):
        assert word in band, word


def test_top_exposures_and_engagements_open_their_detail():
    r = _function("renderExec")
    assert "sevBar(" in r and "sevBadge(" in r and "proofPill(" in r
    assert "openFinding(" in r and "openEng(" in r


def test_the_trend_uses_first_seen_over_seven_days():
    t = _function("renderExecTrend")
    assert "first_seen" in t and "7" in t


def test_it_degrades_gracefully_when_there_are_no_findings():
    assert "No open findings" in _function("renderExec")       # empty state, not a crash
    assert "Could not load findings" in _function("loadExec")  # a failed fetch is handled
