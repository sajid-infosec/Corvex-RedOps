"""Crawl -> fuzzer hand-off for cookie & JWT insertion points.

The injection fuzzer builds cookie and JWT insertion points from the asset
metadata overlay (``cookies`` = cookie names, ``jwts`` = carried tokens). Those
keys used to be populated only from imported proxy/API traffic, so on a plain
crawl-driven scan the cookie and JWT points never fired. These tests prove the
live crawler now captures that material passively and emits it in the EXACT shape
``build_points`` consumes, and that the hand-off produces the expected points.

Non-live: a fake HTTP client serves canned responses; no network, no browser.
JSON/XML request-body capture is intentionally NOT done by the crawler (the SPA
crawler observes request URLs, not bodies) — asserted at the end.
"""
from __future__ import annotations

import base64
import json
import logging
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from pentestiq.checks.base import HttpClient, Response
from pentestiq.crawler import Crawler
from pentestiq.crawler.capture import (
    SessionCapture, looks_like_jwt, redact_token,
    cookie_pairs_from_set_cookie, cookie_pairs_from_cookie_header,
)
from pentestiq.fuzzing.points import build_points


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _jwt(header: dict, payload: dict, signature: str = "SIGSIG") -> str:
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg(header)}.{seg(payload)}.{signature}"


HDR_TOK = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42", "role": "user"})
COOKIE_TOK = _jwt({"alg": "none"}, {"admin": False})


class FakeSite(HttpClient):
    """Serves a tiny two-page site. Optional Set-Cookie on the root response and
    an optional cookie-jar (``cookie_header``) that mimics an authenticated client.
    Counts requests so passivity (no extra traffic from capture) can be asserted."""

    def __init__(self, *, set_cookie: str | None = None, jar: str | None = None,
                 status: int = 200):
        self.set_cookie = set_cookie
        self.jar = jar
        self.status = status
        self.hits: list[str] = []

    def request(self, method, url, headers=None, data=None):
        self.hits.append(url)
        path = urlsplit(url).path or "/"
        if self.status != 200:
            return Response(status=self.status, headers={}, text="", elapsed_ms=1.0, url=url)
        hdrs = {"content-type": "text/html"}
        if path == "/" and self.set_cookie:
            hdrs["set-cookie"] = self.set_cookie
        body = '<a href="/next">n</a>' if path == "/" else "ok"
        return Response(status=200, headers=hdrs, text=body, elapsed_ms=1.0, url=url)

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    # present only when jar is configured -> mimics RealHttpClient/SessionClient
    def cookie_header(self, url: str) -> str:
        return self.jar or ""


def _ctx(extra):
    return SimpleNamespace(base_url="http://app.test",
                           primary=SimpleNamespace(headers={}), extra=extra)


# --------------------------------------------------------------------------- #
# capture unit: JWT shape detection
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("tok", [HDR_TOK, COOKIE_TOK,
                                 _jwt({"typ": "JWT"}, {"x": 1}),      # typ-only header
                                 _jwt({"alg": "RS256"}, {}, "")])     # empty signature ok
def test_looks_like_jwt_accepts_well_shaped(tok):
    assert looks_like_jwt(tok) is True


@pytest.mark.parametrize("bad", ["abc", "not.a.jwt", "", "x.y.z", "a.b",
                                 "a.b.c.d", HDR_TOK + " extra", None, 123,
                                 _jwt({"foo": "bar"}, {"a": 1})])     # header lacks alg/typ
def test_looks_like_jwt_rejects_malformed(bad):
    assert looks_like_jwt(bad) is False


def test_redact_token_never_reveals_token():
    red = redact_token(HDR_TOK)
    assert "alg=HS256" in red and HDR_TOK not in red and HDR_TOK[8:] not in red


def test_cookie_parsers():
    assert cookie_pairs_from_set_cookie("sid=abc; Path=/; HttpOnly; Secure") == [("sid", "abc")]
    assert cookie_pairs_from_set_cookie("") == []
    assert cookie_pairs_from_cookie_header("a=1; b=2; junk; c=3") == [
        ("a", "1"), ("b", "2"), ("c", "3")]


# --------------------------------------------------------------------------- #
# capture unit: SessionCapture accumulation / dedup / cap (the spa.py code path)
# --------------------------------------------------------------------------- #
def test_session_capture_dedup_and_shape():
    cap = SessionCapture()
    cap.observe_cookie("session", COOKIE_TOK, "http://app.test/login")
    cap.observe_cookie("session", COOKIE_TOK, "http://app.test/")   # dup name + dup token
    cap.observe_request_headers({"Authorization": f"Bearer {HDR_TOK}"}, "http://app.test")
    res = SimpleNamespace(cookies=[], jwts=[])
    cap.finalize(res)
    assert res.cookies == ["session"]                               # de-duped
    tokens = {e["token"] for e in res.jwts}
    assert tokens == {COOKIE_TOK, HDR_TOK}
    for e in res.jwts:                                              # EXACT shape build_points reads
        assert set(e) == {"token", "url", "carrier", "name"}
    carriers = {(e["carrier"], e["name"]) for e in res.jwts}
    assert ("cookie", "session") in carriers and ("header", "Authorization") in carriers


def test_session_capture_jwt_cap():
    cap = SessionCapture(max_jwts=2)
    for i in range(5):
        cap.observe_cookie(f"c{i}", _jwt({"alg": "HS256"}, {"n": i}), "http://app.test")
    res = SimpleNamespace(cookies=[], jwts=[])
    cap.finalize(res)
    assert len(res.jwts) == 2                                       # capped
    assert len(res.cookies) == 5                                    # names not capped at this level


# --------------------------------------------------------------------------- #
# live-crawler capture (static Crawler) -> to_check_metadata
# --------------------------------------------------------------------------- #
def test_crawl_captures_set_cookie_and_bearer():
    http = FakeSite(set_cookie=f"session={COOKIE_TOK}; Path=/; HttpOnly")
    r = Crawler(http=http).crawl("http://app.test/", headers={"Authorization": f"Bearer {HDR_TOK}"})
    md = r.to_check_metadata()
    assert md["cookies"] == ["session"]
    assert {e["token"] for e in md["jwts"]} == {COOKIE_TOK, HDR_TOK}
    assert {(e["carrier"], e["name"]) for e in md["jwts"]} == {
        ("cookie", "session"), ("header", "Authorization")}
    # metadata jwts carry EXACTLY the keys build_points consumes
    assert all(set(e) == {"token", "url", "carrier", "name"} for e in md["jwts"])


def test_crawl_captures_from_cookie_jar():
    # no Set-Cookie on the wire; the authenticated client's jar carries the cookies
    http = FakeSite(jar=f"auth={HDR_TOK}; theme=dark")
    r = Crawler(http=http).crawl("http://app.test/")
    md = r.to_check_metadata()
    assert md["cookies"] == ["auth", "theme"]                      # sorted, de-duped
    assert [e["name"] for e in md["jwts"]] == ["auth"]             # only the JWT-shaped value
    assert md["jwts"][0]["carrier"] == "cookie"


def test_crawl_sorted_dedup_cookies():
    http = FakeSite(set_cookie="zeta=1", jar="alpha=2; zeta=3")    # zeta from both sources
    r = Crawler(http=http).crawl("http://app.test/")
    assert r.to_check_metadata()["cookies"] == ["alpha", "zeta"]


# --------------------------------------------------------------------------- #
# the hand-off: metadata -> build_points yields cookie + jwt points
# --------------------------------------------------------------------------- #
def test_handoff_yields_cookie_and_jwt_points():
    http = FakeSite(set_cookie=f"session={COOKIE_TOK}; Path=/")
    md = Crawler(http=http).crawl("http://app.test/",
                                  headers={"Authorization": f"Bearer {HDR_TOK}"}).to_check_metadata()
    pts = build_points(_ctx(md), max_points=200)

    cookie_pts = [p for p in pts if p.location == "cookie"]
    assert {p.param for p in cookie_pts} == {"session"}

    jwt_pts = [p for p in pts if p.location == "jwt"]
    assert jwt_pts, "expected JWT insertion points from captured tokens"
    assert {p.body_template["carrier"] for p in jwt_pts} == {"cookie", "header"}
    # both claim positions of a decoded token are marked (header.* and payload.*)
    assert any(p.param.startswith("header.") for p in jwt_pts)
    assert any(p.param.startswith("payload.") for p in jwt_pts)


# --------------------------------------------------------------------------- #
# graceful degradation — never crash, keys empty, no raw secret logged
# --------------------------------------------------------------------------- #
def test_no_session_material_yields_empty_keys():
    r = Crawler(http=FakeSite()).crawl("http://app.test/")        # no Set-Cookie, no jar, no auth
    md = r.to_check_metadata()
    assert md["cookies"] == [] and md["jwts"] == []
    # hand-off produces no cookie/jwt points, and does not raise
    pts = build_points(_ctx(md), max_points=200)
    assert not [p for p in pts if p.location in ("cookie", "jwt")]


def test_malformed_jwt_in_cookie_not_captured_but_name_is():
    # a non-JWT cookie value: the name is still a fuzzable cookie, but no jwt point
    http = FakeSite(set_cookie="session=not-a-jwt-value; Path=/")
    md = Crawler(http=http).crawl("http://app.test/").to_check_metadata()
    assert md["cookies"] == ["session"]
    assert md["jwts"] == []
    pts = build_points(_ctx(md), max_points=200)
    assert {p.param for p in pts if p.location == "cookie"} == {"session"}
    assert not [p for p in pts if p.location == "jwt"]


def test_empty_crawl_unreachable_no_crash():
    r = Crawler(http=FakeSite(status=0)).crawl("http://app.test/")  # everything unreachable
    md = r.to_check_metadata()
    assert md["cookies"] == [] and md["jwts"] == []


def test_client_without_cookie_jar_does_not_crash():
    # a bare client exposing no cookie_header() (e.g. a lightweight mock)
    class Bare(HttpClient):
        def request(self, method, url, headers=None, data=None):
            return Response(status=200, headers={"content-type": "text/html"},
                            text="ok", elapsed_ms=1.0, url=url)
        def get(self, url, headers=None):
            return self.request("GET", url, headers)
    r = Crawler(http=Bare()).crawl("http://app.test/")
    assert r.to_check_metadata()["cookies"] == []


def test_capture_logs_no_raw_token_or_cookie_value(caplog):
    http = FakeSite(set_cookie=f"session={COOKIE_TOK}; Path=/")
    with caplog.at_level(logging.INFO):
        Crawler(http=http, logger=logging.getLogger("cap-test")).crawl(
            "http://app.test/", headers={"Authorization": f"Bearer {HDR_TOK}"})
    blob = "\n".join(rec.getMessage() for rec in caplog.records)
    # neither full token nor the cookie's JWT value appears in any log line
    assert HDR_TOK not in blob and COOKIE_TOK not in blob
    # the signature segment (the secret-bearing tail) is never logged
    assert "SIGSIG" not in blob


def test_capture_adds_no_extra_requests():
    # passivity: capture reads responses/jar it already has; it issues no requests.
    http = FakeSite(set_cookie=f"session={COOKIE_TOK}", jar=f"session={COOKIE_TOK}")
    Crawler(http=http).crawl("http://app.test/", headers={"Authorization": f"Bearer {HDR_TOK}"})
    # exactly the two pages were fetched ("/" and "/next"); no capture-driven GETs
    assert sorted(urlsplit(u).path for u in http.hits) == ["/", "/next"]


# --------------------------------------------------------------------------- #
# DEFERRED: json/xml request-body capture is not done by the crawler
# --------------------------------------------------------------------------- #
def test_crawler_does_not_emit_json_or_xml_bodies():
    # the SPA crawler observes request URLs, not bodies/content-types, so these
    # keys stay sourced from proxy/API ingest — the crawler must not fabricate them
    md = Crawler(http=FakeSite(set_cookie="s=1")).crawl("http://app.test/").to_check_metadata()
    assert "json_bodies" not in md and "xml_bodies" not in md
