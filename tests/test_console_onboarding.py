"""First-run onboarding + guided deep-scan rail (premium console UX, Dec 2026).

A dismissible welcome tour shows once per browser (state in localStorage) and is
replayable from the Getting started page, which also carries a setup checklist
that reflects real progress. The Deep Scan page gains a step rail (capture ->
credentials) that follows the open tab. All skippable for returning users.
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


def test_the_sidebar_opens_a_getting_started_page():
    assert 'data-view="onboarding" onclick="showView(\'onboarding\')"' in HTML
    assert re.search(r'VTITLE=\{[^}]*onboarding:"Getting started"', SCRIPT)
    assert 'if(v==="onboarding")loadOnboarding()' in _function("showView")


def test_the_page_has_a_checklist_and_a_replay_button():
    page = _section("onboarding")
    for i in ("onb_title", "onb_pct", "onb_bar", "onb_steps"):
        assert f'id="{i}"' in page, i
    assert 'onclick="cvOnbOpen()"' in page             # replay the welcome tour
    load = _function("loadOnboarding")
    assert 'api("/findings")' in load and 'api("/engagements")' in load and "renderOnboarding(" in load


def test_the_checklist_reflects_real_progress():
    r = _function("renderOnboarding")
    for step in ("Run your first scan", "Review your findings", "Open a client report"):
        assert step in r, step
    assert "showView(\\'scan\\')" in r and "showView(\\'findings\\')" in r


def test_the_welcome_overlay_is_an_accessible_dialog():
    assert 'id="cvOnb"' in HTML
    head = HTML.split('id="cvOnb"', 1)[1][:140]
    assert 'role="dialog"' in head and 'aria-modal="true"' in head
    for i in ("ob_title", "ob_body", "ob_dots", "ob_back", "ob_next", "ob_skip"):
        assert f'id="{i}"' in HTML, i


def test_the_tour_shows_once_and_is_skippable():
    assert "cv_onb_seen" in _function("cvOnbSeen")
    assert "cv_onb_seen" in _function("cvOnbMark")
    assert "cvOnbSeen()" in _function("cvMaybeFirstRun")   # returning users do not see it again
    assert "cvMaybeFirstRun()" in SCRIPT                   # wired into start-up / sign-in
    assert "cvOnbMark()" in _function("cvOnbClose")        # skipping marks it seen


def test_the_guided_deep_scan_rail_follows_the_open_tab():
    # Community adaptation: Deep Scan is premium-gated here (no v-deepscan page), so the guided
    # step rail lives on the Getting started page instead of inside the locked Deep Scan page.
    assert 'id="dsrail"' in _section("onboarding")
    assert "dsRail(name)" in _function("dsTab")            # the rail updates with the tab
    rail = _function("dsRailHtml")
    assert '"on"' in rail and '"done"' in rail and "dsTab(" in rail
    steps = SCRIPT.split("const _DS_STEPS=", 1)[1].split("];", 1)[0]
    for step in ("capture", "intercept", "repeater", "intruder", "creds"):
        assert f'"{step}"' in steps, step
    assert "wiz cv-dsrail" in HTML                         # reuses the existing step-rail component
