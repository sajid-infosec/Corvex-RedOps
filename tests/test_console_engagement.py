"""Console redesign, engagement page (overnight queue item 1, 2 Dec 2026).

The engagement page now shows where the engagement is (scope, discover, test, validate,
report, retest), its findings grouped by target with a link to each finding's page, its
scope, and its attack paths as the same coloured route the Overview draws. Before, it opened
with a row of buttons and a flat table, and the attack paths were a dark server-drawn picture.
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


def test_the_page_has_steps_findings_by_target_and_scope():
    page = _function("renderDetail")
    for i in ("dsteps", "dscope", "dtable", "dmeta", "dctrls"):
        assert f'id="{i}"' in page, i
    for v in ("target", "table"):
        assert f'data-dview="{v}"' in page, v
    paint = _function("paintDetail")
    assert "engSteps(" in paint and "scopeHtml(" in paint and "findingsByTarget(" in paint


def test_the_six_steps_follow_the_engagement():
    steps = _function("engSteps")
    for name in ("Scope", "Discover", "Test", "Validate", "Report", "Retest"):
        assert f'"{name}"' in steps, name
    for state in ("done", "now", "next", "fail"):
        assert f'"{state}"' in steps, state
    assert "lifecycle" in steps and "validated" in steps


def test_findings_by_target_link_to_each_finding_and_show_proof():
    body = _function("findingsByTarget")
    assert "openFinding(" in body and "proofPill(" in body and "assetCell(" in body
    assert "false_positive" in body          # findings marked "not a finding" are left out here


def test_scope_lists_what_is_in_and_out_and_the_rules():
    body = _function("scopeHtml")
    for key in ("in_scope", "exclusions", "authorized_by", "enforcement", "safe_mode"):
        assert key in body, key


def test_attack_paths_use_the_coloured_route_not_the_dark_picture():
    card = _function("attackPathCard")
    assert "pathMap(" in card and "a.svg" not in card
