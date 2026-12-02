"""Console redesign, quick search (overnight queue item 6, 2 Dec 2026).

Ctrl K (Cmd K on a Mac), or the Search button in the top bar, opens one box that finds pages,
a few common actions, open findings and engagements as you type. Arrow keys move, Enter opens,
Esc closes and puts focus back where it was.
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


def test_top_bar_has_a_search_button_with_the_shortcut():
    top = HTML.split('<div class="top">', 1)[1].split("</div>", 1)[0]
    assert 'onclick="openQS()"' in top
    assert 'aria-keyshortcuts="Control+K Meta+K"' in top
    assert '<use href="#i-search"/>' in top


def test_search_box_is_an_accessible_dialog_with_a_listbox():
    box = HTML.split('<div id="qs" class="qs" hidden', 1)[1].split('<div id="app">', 1)[0]
    assert 'role="dialog" aria-modal="true"' in box
    assert 'id="qs_q" role="combobox"' in box and 'aria-controls="qs_list"' in box
    assert 'id="qs_list" role="listbox"' in box
    assert 'onkeydown="qsKey(event)"' in box


def test_ctrl_k_opens_it_and_esc_closes_it_and_returns_focus():
    assert re.search(r'\(e\.ctrlKey\|\|e\.metaKey\)[^\n]*e\.key\.toLowerCase\(\)==="k"', SCRIPT)
    key = _function("qsKey")
    for k in ('"ArrowDown"', '"ArrowUp"', '"Enter"', '"Escape"'):
        assert k in key, k
    assert "aria-activedescendant" in SCRIPT
    close = _function("closeQS")
    assert "QS.back" in close and ".focus()" in close


def test_it_finds_pages_actions_findings_and_engagements():
    items = _function("qsItems")
    assert '#nav a[data-view]' in items
    assert "openFinding(" in items and "openEng(" in items
    assert "showFindings(" in items and "gotoSettings('card-appearance')" in items
    assert 'api("/findings")' in _function("openQS")
    render = _function("renderQS")
    assert 'role="option"' in render and "Nothing matches" in render
