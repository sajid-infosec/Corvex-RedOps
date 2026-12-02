"""Console redesign, top bar (overnight queue item 7, 2 Dec 2026).

The top bar used to say "demo · owner" in a chip and show the first letter of the role in the
avatar. Now the avatar shows the person's initials, and their name and role sit beside it on
two lines (hidden on phones, where the avatar's label still says who is signed in).
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _function(name):
    m = re.search(r"function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def _top():
    return HTML.split('<div class="top">', 1)[1].split('<div class="content">', 1)[0]


def test_name_and_role_sit_beside_the_avatar_not_in_a_dot_joined_chip():
    top = _top()
    assert '<span id="who">' not in top.split('class="me"', 1)[0], "the old who chip is still there"
    me = top.split('<div class="me">', 1)[1]
    assert 'id="avatar" role="img"' in me
    assert '<b id="who">' in me and '<small id="whorole">' in me
    assert '+" · "+me.role' not in SCRIPT


def test_avatar_shows_initials_and_says_who_is_signed_in():
    body = _function("initials")
    assert r"split(/[\s._-]+/)" in body
    assert "slice(0,2)" in body and "toUpperCase()" in body
    show = _function("showMe")
    assert '$("avatar")' in show and ".textContent=initials(" in show
    assert "Signed in as " in show and 'setAttribute("aria-label"' in show
    assert '$("whorole").textContent=_cap(' in show
    assert "showMe(me)" in SCRIPT


def test_name_and_role_are_hidden_on_phones():
    assert re.search(r"@media\(max-width:700px\)\{[^}]*\.me-t\{display:none\}", HTML)
