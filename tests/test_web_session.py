"""P2-7a: authenticated session management — cookie jar, form/JSON login,
session-validity detection, automatic re-auth, and the web-module wiring that
makes the crawl + checks run the logged-in surface."""
from __future__ import annotations

import http.server
import json
import logging
import threading
import urllib.parse
from types import SimpleNamespace

import pytest

from pentestiq.checks.base import RealHttpClient, Response
from pentestiq.checks.session import establish_session, session_valid, SessionClient


# --------------------------------------------------------------------------- #
# loopback app: /login (form), /auth (json token), /me (protected)
# --------------------------------------------------------------------------- #
class _App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body="", headers=None):
        b = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode()
        if self.path == "/login":
            d = urllib.parse.parse_qs(raw)
            if d.get("username") == ["admin"] and d.get("password") == ["secret"]:
                return self._send(200, "welcome", {"Set-Cookie": "sess=abc123; Path=/"})
            return self._send(401, "bad login")
        if self.path == "/auth":
            try:
                d = json.loads(raw)
            except ValueError:
                d = {}
            if d.get("username") == "admin" and d.get("password") == "secret":
                return self._send(200, json.dumps({"data": {"access_token": "TKN-XYZ"}}))
            return self._send(401, "bad")
        self._send(404)

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        auth = self.headers.get("Authorization", "")
        if "sess=abc123" in cookie or auth == "Bearer TKN-XYZ":
            return self._send(200, "<h1>dashboard</h1> logged in as admin <a href=/me>me</a>")
        self._send(401, "<form id=login>please log in</form>")


@pytest.fixture()
def app():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _App)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()


FORM = {"url": "/login", "type": "form", "username": "admin", "password": "secret",
        "logout_marker": "id=login"}
TOKEN = {"url": "/auth", "type": "json", "username": "admin", "password": "secret",
         "token_field": "data.access_token", "logout_marker": "id=login"}


# --------------------------------------------------------------------------- #
# cookie jar on RealHttpClient
# --------------------------------------------------------------------------- #
def test_cookie_jar_persists_set_cookie(app):
    c = RealHttpClient(cookies=True)
    c.request("POST", app + "/login", headers={"Content-Type": "application/x-www-form-urlencoded"},
              data="username=admin&password=secret")
    assert "sess=abc123" in c.cookie_header(app + "/me")
    c.clear_cookies()
    assert c.cookie_header(app + "/me") == ""


def test_no_cookie_jar_by_default():
    c = RealHttpClient()
    assert c.cookie_header("http://x/") == ""      # off by default → no session leakage


# --------------------------------------------------------------------------- #
# establish_session
# --------------------------------------------------------------------------- #
def test_form_login_sets_cookie_session(app):
    c = RealHttpClient(cookies=True)
    s = establish_session(c, FORM, app)
    assert s.ok and not s.auth_header
    assert session_valid(c, app + "/me", s) is True


def test_json_token_login(app):
    c = RealHttpClient(cookies=True)
    s = establish_session(c, TOKEN, app)
    assert s.ok and s.auth_header == {"Authorization": "Bearer TKN-XYZ"}   # dotted token path
    assert session_valid(c, app + "/me", s) is True


def test_bad_credentials_no_session(app):
    s = establish_session(RealHttpClient(cookies=True),
                          {**FORM, "password": "wrong"}, app)
    assert s.ok is False


def test_missing_credentials_is_silent(app):
    # the account-enum-only login config (no password) → not a session request
    s = establish_session(RealHttpClient(cookies=True), {"url": "/login", "field": "email"}, app)
    assert s.ok is False and "no url/credentials" in s.detail


def test_off_host_login_refused(app):
    s = establish_session(RealHttpClient(cookies=True),
                          {**FORM, "url": "http://evil.example/login"}, app)
    assert s.ok is False and "off-host" in s.detail


def test_session_invalid_when_logged_out(app):
    c = RealHttpClient(cookies=True)
    s = establish_session(c, FORM, app)
    c.clear_cookies()                              # drop the session
    assert session_valid(c, app + "/me", s) is False


# --------------------------------------------------------------------------- #
# SessionClient: token injection + automatic re-auth
# --------------------------------------------------------------------------- #
def test_session_client_reauths_after_drop(app):
    c = RealHttpClient(cookies=True)
    s = establish_session(c, FORM, app)
    sc = SessionClient(c, s, FORM, app)
    c.clear_cookies()                              # simulate expiry
    r = sc.get(app + "/me")
    assert r.status == 200 and "dashboard" in r.text    # transparently re-authenticated


def test_session_client_injects_token(app):
    c = RealHttpClient(cookies=True)
    s = establish_session(c, TOKEN, app)
    # a fresh cookieless client proves the token (not a cookie) carries the session
    sc = SessionClient(RealHttpClient(), s, TOKEN, app)
    assert sc.get(app + "/me").status == 200


def test_session_client_identity_header_overrides_session(app):
    # a per-identity Authorization passed by an authz check must override the session token
    c = RealHttpClient(cookies=True)
    s = establish_session(c, TOKEN, app)
    sc = SessionClient(c, s, TOKEN, app)
    merged = sc._with_auth({"Authorization": "Bearer OTHER"})
    assert merged["Authorization"] == "Bearer OTHER"


# --------------------------------------------------------------------------- #
# web-module wiring: authenticated discover
# --------------------------------------------------------------------------- #
def test_web_discover_establishes_session(app):
    from pentestiq.models import Asset, AssetType
    from pentestiq.modules.web import WebModule
    notes = []
    ctx = SimpleNamespace(
        asset=Asset(type=AssetType.WEB, identifier=app,
                    metadata={"base_url": app, "spa_crawl": False, "login": FORM,
                              "crawl_max_pages": 5}),
        extra={}, rate_limiter=None, logger=logging.getLogger("t"),
        control=None, note=notes.append)
    WebModule().discover(ctx)
    assert ctx.extra.get("web_authenticated") is True
    # single identity → the authenticated client is reused for the checks
    assert ctx.extra.get("checks_http_client") is not None


def test_web_discover_notes_login_failure(app):
    from pentestiq.models import Asset, AssetType
    from pentestiq.modules.web import WebModule
    notes = []
    ctx = SimpleNamespace(
        asset=Asset(type=AssetType.WEB, identifier=app,
                    metadata={"base_url": app, "spa_crawl": False,
                              "login": {**FORM, "password": "wrong"}, "crawl_max_pages": 5}),
        extra={}, rate_limiter=None, logger=logging.getLogger("t"),
        control=None, note=notes.append)
    WebModule().discover(ctx)
    assert ctx.extra.get("web_authenticated") is None
    assert any("login failed" in n for n in notes)
