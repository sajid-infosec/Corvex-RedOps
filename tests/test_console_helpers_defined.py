"""Every helper the redesigned console pages call must exist in this edition (3 Dec 2026).

The Community console called gotoSettings() from the Reports page and from quick search's
"Change the theme" shortcut, but only Premium defined it, so both threw an error in Community.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8").split("<script>", 1)[1]

HELPERS = ("gotoSettings", "showView", "openFinding", "openEng", "showFindings", "sevShape", "akind", "sevBar",
           "_pl", "_cap", "fmtDate", "toast", "initials", "openReport", "downloadSbom", "shareEng", "esc", "api")


def test_every_helper_the_pages_call_is_defined():
    for name in HELPERS:
        called = re.search(r"\b%s\(" % re.escape(name), SCRIPT)
        defined = re.search(r"(?:async\s+)?function\s+%s\s*\(|(?:const|let|var)\s+%s\s*=" % (re.escape(name), re.escape(name)), SCRIPT)
        assert not called or defined, f"{name}() is called but never defined"
