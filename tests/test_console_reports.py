"""Console redesign, Reports page (overnight queue item 5, 2 Dec 2026).

One place for every engagement's client reports: a card per engagement with the technical
report and the executive summary as cover thumbnails, whether it is ready to send, and the
exports (HTML, PDF, Word, Markdown, SARIF). Before, reports were only reachable from a menu on
each engagement's page.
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
    assert m, view
    return m.group(1)


def test_the_menu_opens_a_reports_page():
    nav = HTML.split('<nav class="nav" id="nav">', 1)[1].split("</nav>", 1)[0]
    assess = nav.split('<div class="grp">Assess</div>', 1)[1].split('<div class="grp">', 1)[0]
    assert 'data-view="reports" onclick="showView(\'reports\')"' in assess
    assert re.search(r'VTITLE=\{[^}]*reports:"Reports"', SCRIPT)
    assert 'if(v==="reports")loadReports()' in _function("showView")


def test_reports_page_has_a_card_per_engagement_with_covers_and_exports():
    page = _section("reports")
    assert 'id="rp_title"' in page and 'id="rp_list"' in page
    assert 'api("/findings")' in _function("loadReports")
    body = _function("renderReports")
    assert "reportCover(" in body and "openReport(" in body
    for call in ('"html","full"', '"pdf","full"', '"docx","full"', '"md","full"', '"sarif","full"',
                 '"html","exec"', '"pdf","exec"', '"docx","exec"'):
        assert call in body, call
    cover = _function("reportCover")
    assert "sevBar(" in cover and "#logo-mark" in cover


def test_unfinished_engagements_say_their_report_is_not_ready():
    body = _function("renderReports")
    assert "Ready to send" in body and "Not ready" in body
