"""Console redesign, New scan page (overnight queue item 4, 2 Dec 2026).

The page asks "What are you testing?", groups the templates (applications, infrastructure,
code and cloud, results you already have), gives each a coloured icon for its kind, and shows
three steps (pick what to test, targets and scope, start). Before, it was one flat grid of
outlined icons with no sense of where you were in setting up a scan.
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


def test_the_page_asks_what_you_are_testing_and_shows_the_steps():
    page = _section("scan")
    assert "What are you testing?" in page and 'id="scan_wiz"' in page
    steps = _function("scanSteps")
    for label in ("Pick what to test", "Targets and scope", "Start the scan"):
        assert label in steps, label
    assert "scanSteps(1)" in _function("renderTemplateGallery")
    assert "scanSteps(2)" in _function("pickTemplate")


def test_templates_are_grouped_and_every_one_is_in_a_group():
    groups = SCRIPT.split("const _TPL_GROUPS=", 1)[1].split(";\n", 1)[0]
    for name in ("Applications", "Infrastructure", "Code and cloud", "Results you already have"):
        assert name in groups, name
    order = re.findall(r'\["([a-z_]+)","', SCRIPT.split("const _TPL_ORDER=", 1)[1].split(";", 1)[0])
    assert order and all(f'"{k}"' in groups for k in order)


def test_each_template_icon_is_coloured_by_kind():
    tint = SCRIPT.split("const _TPL_TINT=", 1)[1].split("}", 1)[0]
    order = re.findall(r'\["([a-z_]+)","', SCRIPT.split("const _TPL_ORDER=", 1)[1].split(";", 1)[0])
    assert all(f"{k}:" in tint for k in order)
    assert "_TPL_TINT[" in _function("renderTemplateGallery")
    assert "_TPL_TINT[" in _function("pickTemplate") and "_TPL_TINT[" in _function("renderQuickLaunch")
