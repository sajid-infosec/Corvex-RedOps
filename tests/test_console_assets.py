"""Console redesign, Assets page (overnight queue item 3, 2 Dec 2026).

The inventory gets a title that counts what it holds, a row of kinds with coloured icons that
filter the list, and rows that show each asset's kind as an icon tile and its findings as a
severity bar. Before, kinds were plain words, findings were a run of number chips and
internet-facing assets carried an "ext" tag.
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
    assert m
    return m.group(1)


def test_the_page_counts_what_it_holds_and_has_a_kind_row():
    page = _section("inventory")
    assert 'id="inv_title"' in page and 'id="inv_kinds"' in page
    assert "inv_title" in _function("renderInventory")


def test_kinds_have_coloured_icons_and_filter_the_list():
    kinds = _function("renderInvKinds")
    assert "invKind(" in kinds and "atile" in kinds
    for k in ("domain", "ip", "cidr", "app", "url"):
        assert k in SCRIPT.split("const INVKIND=", 1)[1].split(";", 1)[0], k


def test_rows_show_kind_tiles_severity_bars_and_say_internet_facing():
    rows = _function("renderInventory")
    assert "invKindTile(" in rows and "sevBar(" in rows and "Internet-facing" in rows
    assert ">ext<" not in rows
    assert "renderInvKinds(" in rows
