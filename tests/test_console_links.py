"""Console links: the address follows the view (#/findings, #/engagement/<id>,
#/finding/<engagement>/<finding>), so a page can be bookmarked, shared, refreshed and left with
Back. Before, the address stayed "/" everywhere, and typing /findings reached the API instead of
the page (smoke pass, 10 Dec 2026). Hash links always load the console's own page, so they never
collide with an API path.
"""
from __future__ import annotations

import json
import re
import socket
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_views_write_their_link_without_adding_history_while_routing():
    show = _function("showView")
    assert "_pushRoute(" in show and "!_ROUTING" in show
    assert '"engagement/"+encodeURIComponent(CUR)' in show
    push = _function("_pushRoute")
    assert "history.replaceState" in push and "history.pushState" in push     # first link replaces, not adds


def test_links_open_engagements_findings_and_views():
    route = _function("routeFromHash")
    for piece in ('v==="engagement"&&a', "openEng(a)", 'v==="finding"&&a&&b', "openFinding(a,b)",
                  'classList.contains("view")', "_ROUTING=false"):
        assert piece in route, piece
    assert 'addEventListener("popstate"' in SCRIPT
    assert '_pushRoute("finding/"' in _function("openFinding")


def test_sign_in_and_start_up_follow_the_link():
    assert SCRIPT.count("if(!routeFromHash())showView(\"overview\")") >= 4     # start-up, sign-in, password, email
    assert 'if(TOKEN){showApp();setStatus();if(!routeFromHash())showView("overview");}' in SCRIPT


def test_an_unknown_engagement_falls_back_to_the_list():
    eng = _function("openEng")
    assert "if(!r.ok)" in eng and 'showView("engagements")' in eng


# ------------------------------------------------------------------ in a real browser (opt-in)
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.live
def test_links_in_a_browser(tmp_path):
    sync_api = pytest.importorskip("playwright.sync_api")
    import shutil
    import uvicorn
    from fastapi.testclient import TestClient
    from pentestiq.api.app import create_app
    from pentestiq.auth.service import AuthService
    from pentestiq.config import AppConfig
    from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    db = str(tmp_path / "pentestiq.db")
    app = create_app(store=SqliteEngagementStore(db), config=AppConfig(data_dir=str(tmp_path)),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    H = {"Authorization": "Bearer " + tok}
    report = {"target_url": "http://blog.example.com/", "effective_url": "http://blog.example.com/",
              "interesting_findings": [{"url": "http://blog.example.com/xmlrpc.php", "to_s": "XML-RPC enabled",
                                        "type": "xmlrpc"}], "users": {"admin": {"id": 1}}}
    r = c.post("/engagements/ingest", headers=H,
               files={"file": ("wp.json", json.dumps(report).encode(), "application/json")})
    eid = r.json()["engagement_id"]
    fid = c.get(f"/engagements/{eid}", headers=H).json()["engagement"]["findings"][0]["id"]

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    base, errors = f"http://127.0.0.1:{port}", []
    try:
        with sync_api.sync_playwright() as p:
            b = p.chromium.launch(**({"executable_path": chrome} if chrome else {}), args=["--no-sandbox"])
            pg = b.new_page()
            pg.on("pageerror", lambda e: errors.append(str(e)))
            on = lambda: pg.evaluate("[...document.querySelectorAll('.view.on')].map(e=>e.id).join()")
            pg.goto(base + "/#/findings")
            pg.wait_for_timeout(500)
            pg.evaluate("t=>setToken(t)", tok)
            pg.wait_for_timeout(800)
            assert on() == "v-findings"                                  # sign-in lands on the link
            pg.goto(f"{base}/#/engagement/{eid}")
            pg.wait_for_timeout(1000)
            assert on() == "v-dashboard"
            pg.reload()
            pg.wait_for_timeout(1000)
            assert on() == "v-dashboard" and pg.url.endswith(eid)        # refresh keeps it
            pg.goto(f"{base}/#/finding/{eid}/{fid}")
            pg.wait_for_timeout(1000)
            assert on() == "v-finding"
            pg.evaluate("showView('reports')")
            pg.wait_for_timeout(300)
            assert pg.url.endswith("#/reports")
            pg.go_back()
            pg.wait_for_timeout(800)
            assert on() == "v-finding"                                    # Back
            pg.goto(base + "/#/engagement/nope")
            pg.wait_for_timeout(1000)
            assert on() == "v-engagements"
            b.close()
    finally:
        server.should_exit = True
    assert not errors, errors
