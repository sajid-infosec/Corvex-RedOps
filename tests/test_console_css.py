"""The console must not reference CSS custom properties it never defines.

An undefined `var(--x)` fails silently: the declaration is dropped, so a stroke,
fill or colour simply disappears. That is how the posture-trend line, its legend
swatch and the "Open now" figure vanished (they used --accent; the theme
defines --acc).
"""
import re
from pathlib import Path

CONSOLE = Path(__file__).resolve().parents[1] / "pentestiq" / "api" / "static" / "index.html"


def test_every_css_var_used_is_defined():
    html = CONSOLE.read_text(encoding="utf-8")
    defined = set(re.findall(r"(--[A-Za-z0-9_-]+)\s*:", html))
    # var(--x) with no fallback; var(--x, fallback) is allowed to be undefined
    used = set(re.findall(r"var\(\s*(--[A-Za-z0-9_-]+)\s*\)", html))
    missing = sorted(used - defined)
    assert not missing, f"undefined CSS custom properties used in the console: {missing}"


def _theme_blocks(html: str) -> list[str]:
    """The default (Mist navy) tokens and the four theme blocks of the design layer. The
    console has been light only since 2 Dec 2026; the old light/dark switch is gone."""
    layer = html.split("<!--cv:fonts-->", 1)[1].split("<!--/cv:layer-->", 1)[0]
    return re.findall(r'\n:root(?:\[data-theme="[a-z]+"\])?\{(.*?)\n?\}', layer, re.S)


def test_themes_use_their_own_accents_not_the_retired_purple():
    blocks = _theme_blocks(CONSOLE.read_text(encoding="utf-8"))
    assert len(blocks) == 5
    for block in blocks:
        for retired in ("#9333ea", "#5457e6", "#4f46e5"):
            assert retired not in block.lower(), f"a theme still uses retired accent {retired}"


def test_active_nav_is_readable():
    html = CONSOLE.read_text(encoding="utf-8")
    rule = next(l for l in html.splitlines() if l.startswith(".nav a.active{"))
    assert "color:var(--acc)" in rule and "background:var(--nav-on)" in rule


def test_severity_donut_text_follows_the_theme():
    html = CONSOLE.read_text(encoding="utf-8")
    assert 'fill="#eaf1fb"' not in html and 'stroke="#1e2c49"' not in html
    assert "fill:var(--txt)" in html
