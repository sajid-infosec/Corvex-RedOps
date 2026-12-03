"""Console text names no third-party tool (3 Dec 2026).

The Firewall ruleset scan template described itself as a "nipper-class audit", naming a
commercial product on the New scan page. This reads every piece of prose in the console
page: text between tags, and string literals in the script that contain a space (so
functional identifiers such as the importer id 'burp' or a source key stay allowed).
"""
from __future__ import annotations

import re
from pathlib import Path

from tests.test_user_facing_names import TOOLS

# a hyphen after the name still counts here ("nipper-class")
NAMED = re.compile(r"(?<![\w./-])(?:" + "|".join(re.escape(n) for n in TOOLS) + r")(?!\w)", re.I)
PAGE = (Path(__file__).resolve().parents[1] / "pentestiq/api/static/index.html").read_text(encoding="utf-8")


def _prose():
    html, _, script = PAGE.partition("<script>")
    html = re.sub(r"<style.*?</style>", " ", html, flags=re.S)
    for t in re.split(r"<[^>]+>", html):
        if t.strip():
            yield t.strip()
    for m in re.finditer(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`", script):
        s = next(g for g in m.groups() if g is not None)
        if " " in s:
            yield s


def test_console_prose_names_no_tool():
    hits = sorted({NAMED.search(s).group(0) + ": " + s[:90] for s in _prose() if NAMED.search(s)})
    assert hits == []
