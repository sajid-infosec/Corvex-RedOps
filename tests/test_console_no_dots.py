"""Console review, dot-separated lines (3 Dec 2026).

Testers read "a · b · c" status lines as generated text. The console no longer joins facts with
middle dots anywhere a person can see them: status lines, toasts, tooltips, the manual and the
menu footer use commas, words or parentheses instead.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")


def _without_comments(text):
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def test_no_middle_dot_separators_anywhere_people_can_see():
    visible = _without_comments(HTML)
    hits = [m.start() for m in re.finditer(r" · |&middot;", visible)]
    assert not hits, [visible[max(0, i - 60):i + 40] for i in hits[:5]]


def test_small_leftovers_are_fixed():
    assert "© Corvex-RedOps. <a href=\"/docs\" target=\"_blank\">API reference</a>" in HTML
    assert "— built-in role —" not in HTML
    assert "Corvex-RedOps — User Manual" not in HTML
    assert '<span class="pill">${esc(u.role)}</span>' not in HTML


def test_ranking_factor_labels_have_no_dot_separators():
    src = (ROOT / "pentestiq/intel/threat_intel.py").read_text(encoding="utf-8")
    assert '" · ransomware"' not in src and ", used in ransomware" in src
