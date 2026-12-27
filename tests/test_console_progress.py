"""Live scan progress + toast notifications (premium console UX, Dec 2026).

A Live scans page shows every running, queued or paused scan with live progress,
polled from the existing /engagements and /engagements/{eid}/progress endpoints
(no server-sent-events route exists, so the console polls). A small global watcher
raises a non-blocking toast when a scan finishes, whatever page you are on.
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


def test_the_sidebar_opens_a_live_scans_page():
    assert 'data-view="progress" onclick="showView(\'progress\')"' in HTML
    assert re.search(r'VTITLE=\{[^}]*progress:"Live scans"', SCRIPT)
    assert 'if(v==="progress")loadProgress()' in _function("showView")


def test_the_page_is_a_live_region_with_a_scan_list():
    page = _section("progress")
    for i in ("ls_title", "ls_stats", "ls_list"):
        assert f'id="{i}"' in page, i
    assert 'role="status"' in page and 'aria-live="polite"' in page


def test_it_polls_the_existing_progress_endpoints():
    assert 'api("/engagements")' in _function("loadProgress")
    render = _function("renderProgress")
    assert 'api("/engagements/"+e.id+"/progress")' in render
    assert "progHtml(" in render                      # reuses the console's progress renderer
    assert "setInterval(" in _function("cvStartTick")  # polling, not an SSE stream
    assert "renderProgress(" in _function("cvTick")


def test_a_finished_scan_raises_a_toast():
    assert 'id="cvToasts"' in HTML
    assert "cvToasts" in _function("cvToast")
    det = _function("cvDetectTransitions")
    assert "cvToast(" in det and "Scan finished" in det


def test_toasts_are_global_and_the_watcher_stops_on_sign_out():
    assert "try{cvStartTick();}catch(e){}" in SCRIPT    # started once signed in
    assert "clearInterval(POLL);cvStopTick();" in SCRIPT  # logout stops the watcher


def test_it_is_graceful_with_no_running_scans():
    assert "No scans running" in _function("renderProgress")
    assert "Could not load scans" in _function("loadProgress")


def test_every_endpoint_the_live_scans_page_calls_exists(tmp_path):
    from pentestiq.api.app import create_app
    from pentestiq.auth.service import AuthService
    from pentestiq.config import AppConfig
    from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore
    db = str(tmp_path / "pentestiq.db")
    app = create_app(store=SqliteEngagementStore(db), auth=AuthService(SqliteAuthStore(db), secret_key="s"),
                     config=AppConfig(data_dir=str(tmp_path)))
    routes = {(m, r.path) for r in app.routes for m in getattr(r, "methods", ()) or ()}
    assert ("GET", "/engagements") in routes
    assert ("GET", "/engagements/{eid}/progress") in routes
