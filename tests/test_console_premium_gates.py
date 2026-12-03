"""Premium-only actions say so before and after a click (3 Dec 2026).

In Community the Reports page's Client link, the engagement's Share and Project buttons
and the Report branding, Ticketing, Exposure alerts and Team access settings answer
HTTP 402. The console showed "Could not create share link (402)" and marked none of them.
Now every 402 for a Premium feature shows the upgrade message, and those controls carry a
Premium chip when the edition does not include them.
"""
from __future__ import annotations

import re
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = PAGE.split("<script>", 1)[1]


def _function(name):
    m = re.search(r"(?:async\s+)?function\s+%s\s*\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"{name} not found"
    return m.group(0)


def test_api_turns_a_premium_402_into_the_upgrade_message():
    body = _function("api")
    assert "402" in body and "premium_feature" in body and "premUpsell(" in body


def test_feature_names_read_as_plain_words():
    m = re.search(r"const _FEAT_NAME=\{(.*?)\};", SCRIPT, re.S)
    assert m
    for feat in ("client_portal", "white_label", "remediation_projects", "ticketing", "exposure_alerting",
                 "continuous_scheduling", "team_management"):
        assert feat + ":" in m.group(1), feat


def test_gated_buttons_carry_a_premium_chip():
    assert 'Project${premLock("remediation_projects")}' in SCRIPT
    assert SCRIPT.count('premLock("client_portal")') >= 2          # engagement Share + Reports page Client link


def test_settings_cards_for_premium_features_are_marked():
    body = _function("applyEdition")
    for card, feat in (("card-report-branding", "white_label"), ("card-ticketing-integration", "ticketing"),
                       ("card-exposure-alerts", "exposure_alerting"), ("card-team-access-and-roles", "team_management")):
        assert card in body and feat in body, card
    assert 'id="card-report-branding"' in PAGE      # Premium has no team card here: Team & roles is its own page
