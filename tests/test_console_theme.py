"""The console is light only, in Mist navy by default, and each user can pick one of five
themes in Settings > Appearance. The choice is saved to the user's account (not the
browser), so it follows them to any computer.

Before 2 Dec 2026 the console opened in a dark theme with a light/dark toggle kept in the
browser, used neon cyan accents and gradient fills, and set labels in tracked capitals:
the look 20 to 25 testers called "AI-generated". Sajid chose Mist navy and the five-theme
setting on 2 Dec 2026.
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.models import Role
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
LAYER = HTML.split("<!--cv:fonts-->", 1)[1].split("<!--/cv:layer-->", 1)[0]
CSS = "\n".join(re.findall(r"<style[^>]*>(.*?)</style>", HTML, re.S))
SCRIPT = HTML.split("<script>", 1)[1]
THEMES = ("mist", "white", "periwinkle", "lavender", "sage")


# ---------------------------------------------------------------- account setting (API)
@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "t.db")
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=SqliteEngagementStore(db), auth=auth,
                              config=AppConfig(data_dir=str(tmp_path))))

    def register(name):
        r = c.post("/auth/register", json={"tenant_name": name, "username": name,
                                           "password": "starting-pass-1"})
        assert r.status_code == 201, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}, r.json()["tenant_id"]
    return c, auth, register


def test_the_five_themes_and_the_default():
    from pentestiq.auth.service import DEFAULT_UI_THEME, UI_THEMES
    assert UI_THEMES == THEMES and DEFAULT_UI_THEME == "mist"


def test_a_new_user_gets_mist_navy(ctx):
    c, _, register = ctx
    h, _ = register("ana")
    assert c.get("/me", headers=h).json()["theme"] == "mist"


def test_the_choice_is_saved_to_the_account_and_only_that_account(ctx):
    c, _, register = ctx
    a, _ = register("ana")
    b, _ = register("ben")
    r = c.put("/me/theme", headers=a, json={"theme": "sage"})
    assert r.status_code == 200 and r.json() == {"theme": "sage"}
    assert c.get("/me", headers=a).json()["theme"] == "sage"
    assert c.get("/me", headers=b).json()["theme"] == "mist"
    # a fresh session (another computer) gets the same choice back
    tok = c.post("/auth/login", json={"username": "ana", "password": "starting-pass-1"}).json()["token"]
    assert c.get("/me", headers={"Authorization": "Bearer " + tok}).json()["theme"] == "sage"


@pytest.mark.parametrize("bad", ["dark", "light", "neon", "", "MIST", None, 3])
def test_only_the_five_themes_are_accepted(ctx, bad):
    c, _, register = ctx
    h, _ = register("ana")
    assert c.put("/me/theme", headers=h, json={"theme": bad}).status_code == 422
    assert c.get("/me", headers=h).json()["theme"] == "mist"


def test_every_role_can_change_their_own_theme(ctx):
    c, auth, register = ctx
    _, tenant = register("owner1")
    auth.create_member(tenant, "viewer1", "viewer-pass-123", role=Role.VIEWER)
    tok = c.post("/auth/login", json={"username": "viewer1", "password": "viewer-pass-123"}).json()["token"]
    h = {"Authorization": "Bearer " + tok}
    assert c.put("/me/theme", headers=h, json={"theme": "lavender"}).status_code == 200
    assert c.get("/me", headers=h).json()["theme"] == "lavender"


def test_an_api_key_has_no_account_to_save_a_theme_on(ctx):
    c, auth, register = ctx
    _, tenant = register("owner1")
    key, _ = auth.create_api_key(tenant, "ci", Role.MEMBER)
    h = {"X-API-Key": key}
    assert c.get("/me", headers=h).json()["theme"] == "mist"
    assert c.put("/me/theme", headers=h, json={"theme": "sage"}).status_code == 409


def test_signed_out_callers_cannot_save_a_theme(ctx):
    c, _, _ = ctx
    assert c.put("/me/theme", json={"theme": "sage"}).status_code == 401


def test_databases_from_older_versions_get_the_column_in_place(tmp_path):
    db = str(tmp_path / "old.db")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
                "password_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
    con.execute("INSERT INTO users VALUES ('u1', 'old', 'x', '2026-01-01T00:00:00Z')")
    con.commit()
    con.close()
    store = SqliteAuthStore(db)
    assert store.get_user_theme("u1") is None
    assert store.set_user_theme("u1", "white") is True
    assert store.get_user_theme("u1") == "white"
    assert store.set_user_theme("nobody", "white") is False


# ---------------------------------------------------------------- the console page
def _tokens(block: str) -> dict:
    return dict(re.findall(r"(--[a-z0-9-]+):\s*([^;]+);", block))


def _root() -> dict:
    m = re.search(r"\n:root\{(.*?)\n\}", LAYER, re.S)
    assert m, "no :root token block in the design layer"
    return _tokens(m.group(1))


def _theme(name: str) -> dict:
    m = re.search(r':root\[data-theme="%s"\]\{(.*?)\}' % name, LAYER, re.S)
    assert m, f"no {name} theme block"
    return {**_root(), **_tokens(m.group(1))}


def test_the_console_opens_light_in_mist_navy():
    t = _root()
    assert (t["--bg"], t["--bg2"], t["--panel"], t["--acc"], t["--txt"]) == \
        ("#f2f5fa", "#e8eef7", "#ffffff", "#26407c", "#14213d")
    assert "color-scheme:light" in LAYER.replace(" ", "") and "color-scheme:dark" not in CSS.replace(" ", "")


def test_there_is_no_dark_theme_or_light_dark_toggle_any_more():
    assert 'data-theme="light"' not in HTML and 'data-theme="dark"' not in HTML
    for gone in ("toggleTheme", 'id="themebtn"', "ptiq_theme"):
        assert gone not in HTML, gone


@pytest.mark.parametrize("name", THEMES[1:])
def test_each_other_theme_is_a_block_of_colour_values(name):
    t = _theme(name)
    assert t["--bg"] != _root()["--bg"] and t["--acc"] != _root()["--acc"]


def _lum(hexc: str) -> float:
    h = hexc.strip().lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _contrast(a: str, b: str) -> float:
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


@pytest.mark.parametrize("name", THEMES)
def test_every_theme_keeps_text_readable(name):
    t = _root() if name == "mist" else _theme(name)
    pairs = [("--txt", "--panel"), ("--txt", "--bg"), ("--mut", "--panel"), ("--mut", "--bg2"),
             ("--dim", "--panel"), ("--dim", "--bg2"), ("--acc", "--panel")]
    for fg, bg in pairs:
        assert _contrast(t[fg], t[bg]) >= 4.5, f"{name}: {fg} on {bg} is {_contrast(t[fg], t[bg]):.2f}"
    assert _contrast("#ffffff", t["--acc"]) >= 4.5, f"{name}: white on the accent button"


def test_meaning_colours_are_the_same_in_every_theme():
    fixed = ("--crit", "--high", "--med", "--low", "--info", "--ok", "--st-confirmed", "--brand")
    base = {k: _root()[k] for k in fixed}
    assert base["--crit"] == "#be123c" and base["--st-confirmed"] == "#6d28d9" and base["--brand"] == "#c21f16"
    for name in THEMES[1:]:
        m = re.search(r':root\[data-theme="%s"\]\{(.*?)\}' % name, LAYER, re.S)
        overridden = set(_tokens(m.group(1)))
        # Lavender alone moves "proven" off violet, so it does not melt into the purple accent
        allowed = {"--st-confirmed"} if name == "lavender" else set()
        assert not (overridden & set(fixed)) - allowed, (name, overridden & set(fixed))


def test_no_neon_glows_or_gradient_fills():
    for old in ("#4cc2ff", "#39b7f2", "#38b7f2", "#0ea5e9", "#fb5b6b", "#fb8c5b", "#f5c451",
                "#4ec98a", "#8aa0bf", "rgba(34,211,238", "rgba(99,102,241", "rgba(168,85,247",
                "rgba(255,93,115", "rgba(57,183,242", "radial-gradient("):
        assert old not in HTML, old
    # one moving shimmer on loading placeholders is the only gradient left
    grads = [m.start() for m in re.finditer(r"linear-gradient\(", CSS)]
    for pos in grads:
        rule = CSS[CSS.rfind("}", 0, pos) + 1:pos]
        assert ".skel" in rule, rule.strip()[:80]


def test_labels_are_sentence_case_not_tracked_capitals():
    assert "text-transform:uppercase" not in HTML.replace(" ", "")
    assert not re.search(r"letter-spacing:\s*\.(0[89]|1\d?)em", HTML)


def test_the_console_uses_the_brand_logo():
    assert "#c21f16" in HTML.split('<div class="brand">', 1)[1][:600]
    assert "%23c21f16" in HTML.split('rel="icon"', 1)[1][:600]
    assert 'id="mg"' not in HTML and 'id="mg2"' not in HTML


def _section(view: str) -> str:
    m = re.search(r'<section class="view" id="v-%s">(.*?)</section>' % view, HTML, re.S)
    assert m
    return m.group(1)


def test_settings_has_an_appearance_choice_with_the_five_themes():
    s = _section("settings")
    card = s.split('id="card-appearance"', 1)[1].split('<div class="card', 1)[0]
    assert 'role="radiogroup"' in card
    for name in THEMES:
        assert f'data-theme-pick="{name}"' in card, name
    for label in ("Mist navy", "White", "Periwinkle", "Lavender", "Sage"):
        assert label in card, label


def _function(name: str) -> str:
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_picking_a_theme_previews_it_and_saves_it_to_the_account():
    pick = _function("pickTheme")
    assert "applyTheme(" in pick and '"/me/theme"' in pick and '"PUT"' in pick


def test_signing_in_applies_the_saved_theme():
    assert re.search(r'api\("/me"\)\)\.json\(\);.{0,400}applyTheme\(me\.theme', SCRIPT, re.S)


def test_the_last_theme_is_remembered_on_this_computer_only_to_avoid_a_flash():
    apply = _function("applyTheme")
    assert "cv_theme" in apply and "data-theme" in apply
    # unknown or stale values fall back to Mist navy
    assert re.search(r"_THEMES\.indexOf\(\w+\)\s*<\s*0", apply)
