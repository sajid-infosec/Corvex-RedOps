"""Remediation / retest board (premium console UX, Dec 2026).

Open findings grouped by owner or by remediation status, with first seen, last
seen and retest state (new / persisting / fixed). Surfaced from /findings; it
shows "Unassigned" when a finding has no owner and "new" when it has no retest
history yet, so it never breaks on missing owner/retest data.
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


def test_the_sidebar_opens_a_remediation_board():
    assert 'data-view="remediation" onclick="showView(\'remediation\')"' in HTML
    assert re.search(r'VTITLE=\{[^}]*remediation:"Remediation board"', SCRIPT)
    assert 'if(v==="remediation")loadRemediation()' in _function("showView")


def test_the_page_has_status_filters_grouping_search_and_a_board():
    page = _section("remediation")
    for i in ("rm_title", "rm_stats", "rm_status", "rm_group", "rm_q", "rm_board"):
        assert f'id="{i}"' in page, i
    for st in ("all", "kev", "proven", "persisting", "new"):
        assert f'data-rmst="{st}"' in page, st
    assert 'value="owner"' in page and 'value="status"' in page    # group by owner or by status


def test_it_reads_from_findings():
    load = _function("loadRemediation")
    assert 'api("/findings")' in load and "renderRemediation(" in load


def test_rows_track_retest_state_and_first_and_last_seen():
    r = _function("renderRemediation")
    assert "lc-badge lc-" in r                       # the new/persisting/fixed retest badge
    assert "first_seen" in r and "updated_at" in r   # first seen + last seen (engagement update)
    assert "First seen" in r and "Last seen" in r
    assert "openFinding(" in r and "sevBadge(" in r


def test_findings_bucket_into_a_remediation_status():
    b = _function("rmBucket")
    for key in ("kev", "proven", "persisting", "new"):
        assert f'"{key}"' in b, key


def test_it_is_graceful_without_owner_or_retest_data():
    r = _function("renderRemediation")
    assert '"Unassigned"' in r                        # no owner -> Unassigned
    assert 'f.lifecycle||"new"' in r                  # no retest history -> new
    assert "No open findings" in r
    assert "Could not load findings" in _function("loadRemediation")
