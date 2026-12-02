"""Console review, Settings (3 Dec 2026).

Settings was eleven or twelve equal cards in two uneven columns, with no grouping. It is now one
column in three groups, Your account, Workspace and Platform, with a list of sections beside it
on wide screens, and its status lines no longer join facts with dots.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _section():
    return HTML.split('<section class="view" id="v-settings">', 1)[1].split("\n      </section>", 1)[0]


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_settings_are_grouped_with_a_section_list():
    sec = _section()
    assert "grid2" not in sec
    assert '<div class="vhead"><h2>Settings</h2>' in sec
    groups = re.findall(r'<h3 class="st-grp" id="st-[a-z]+">([^<]+)</h3>', sec)
    assert groups == ["Your account", "Workspace", "Platform"]
    body = sec.split('<div class="st-body">', 1)[1]
    account = body.split('class="st-grp" id="st-account"', 1)[1].split('class="st-grp"', 1)[0]
    assert 'id="card-appearance"' in account and 'id="card-password"' in account


def test_every_section_link_points_at_a_card():
    sec = _section()
    nav = sec.split('<nav class="st-nav"', 1)[1].split("</nav>", 1)[0]
    links = re.findall(r'<a href="#([a-z0-9-]+)" onclick="stGo\(event,this\)">', nav)
    cards = re.findall(r'<div class="card" id="([a-z0-9-]+)"', sec)
    assert len(links) >= 11 and links == cards


def test_status_lines_do_not_join_facts_with_dots():
    for fn in ("renderUpdateStatus", "loadUpdates", "loadCoverage"):
        assert " · " not in _function(fn), fn
