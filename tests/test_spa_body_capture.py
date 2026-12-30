"""SPA crawl -> fuzzer hand-off for request-BODY insertion points.

The injection fuzzer's richest insertion points — JSON bodies, GraphQL, nested
bracket-forms, XML/SOAP — are built from two asset-metadata maps: ``json_bodies``
(path-template -> parsed JSON object) and ``xml_bodies`` (path-template -> raw
XML/SOAP string). Those used to be populated only from imported API specs / proxy
history: on a live browser (SPA) crawl the request *bodies* the app sent were
never read, so those points never fired, and ``xml_bodies`` had no producer at all.

The SPA crawler now observes each request's method, headers and body passively and
feeds them to ``BodyCapture`` (the testable helper exercised here), which emits the
two maps in the EXACT shape ``build_points`` consumes. These tests use fake request
objects — NO real browser, no network — mirroring how batch 19 tested
``SessionCapture``.
"""
from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest

from pentestiq.crawler.capture import (
    BodyCapture, SessionCapture, parse_json_object, _content_type,
    _MAX_JSON_BODIES, _MAX_XML_BODIES, _MAX_BODY_BYTES,
)
from pentestiq.crawler.model import CrawlResult
from pentestiq.fuzzing.points import build_points


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _ctx(extra):
    """A build_points context: the asset-metadata overlay lands on ``ctx.extra``."""
    return SimpleNamespace(base_url="http://app.test",
                           primary=SimpleNamespace(headers={}), extra=extra)


class FakeRequest:
    """Minimal stand-in for the browser request object: exposes ONLY the four
    attributes the SPA crawler reads (``url``, ``method``, ``headers``,
    ``post_data``). Any other access raises — proving the capture touches nothing
    else (it fetches no response and issues no request)."""

    _ALLOWED = ("url", "method", "headers", "post_data")

    def __init__(self, method, url, headers, post_data):
        object.__setattr__(self, "_d", {"method": method, "url": url,
                                        "headers": headers, "post_data": post_data})
        object.__setattr__(self, "reads", [])

    def __getattr__(self, name):
        if name not in self._ALLOWED:
            raise AssertionError(f"capture accessed unexpected request attribute: {name!r}")
        self.reads.append(name)
        return self._d[name]


def _drive(bcap, req, cap=None):
    """Exactly what spa.py's on_request does with a request: feed its body to the
    body capture and (optionally) its headers to the session/JWT capture."""
    bcap.observe_request(req.method, req.url, req.headers, req.post_data)
    if cap is not None:
        cap.observe_request_headers(req.headers, req.url)


def _jwt(header: dict, payload: dict, sig: str = "SIG") -> str:
    import base64

    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg(header)}.{seg(payload)}.{sig}"


# --------------------------------------------------------------------------- #
# content-type / JSON-object helpers
# --------------------------------------------------------------------------- #
def test_content_type_is_case_insensitive_and_strips_params():
    assert _content_type({"Content-Type": "application/json; charset=utf-8"}) == "application/json"
    assert _content_type({"CONTENT-TYPE": "TEXT/XML"}) == "text/xml"
    assert _content_type({}) == "" and _content_type(None) == ""


def test_parse_json_object_only_accepts_non_empty_dicts():
    assert parse_json_object('{"a": 1}') == {"a": 1}
    assert parse_json_object("[1,2,3]") is None          # top-level array: build_points keys by dict
    assert parse_json_object("{}") is None               # empty object has no leaves
    assert parse_json_object("not json") is None
    assert parse_json_object("") is None and parse_json_object(None) is None


# --------------------------------------------------------------------------- #
# BodyCapture: JSON / GraphQL / XML / SOAP storage in the build_points shape
# --------------------------------------------------------------------------- #
def test_json_body_stored_as_parsed_dict_under_templatized_path():
    bcap = BodyCapture()
    body = {"username": "a", "profile": {"pw": "b"}}
    # an id segment in the path is templatized exactly like the crawler/import path
    _drive(bcap, FakeRequest("POST", "http://app.test/api/users/42",
                             {"content-type": "application/json"}, json.dumps(body)))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {"/api/users/{id}": body}  # PARSED dict, path-template key
    assert res.json_bodies["/api/users/{id}"]["profile"]["pw"] == "b"


def test_json_body_sniffed_without_content_type():
    # no declared content-type, but the body cleanly parses as a JSON object -> stored
    bcap = BodyCapture()
    _drive(bcap, FakeRequest("POST", "http://app.test/save", {}, '{"k": "v"}'))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {"/save": {"k": "v"}}


def test_graphql_envelope_stored_and_yields_graphql_points():
    bcap = BodyCapture()
    envelope = {"query": "query($id:ID!){ user(id:$id){ name } }", "variables": {"id": "1"}}
    _drive(bcap, FakeRequest("POST", "http://app.test/graphql",
                             {"content-type": "application/json"}, json.dumps(envelope)))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    # stored verbatim as a parsed dict with a string `query` (no special-casing)
    assert res.json_bodies == {"/graphql": envelope}
    pts = build_points(_ctx(res.to_check_metadata()), max_points=200)
    gql = [p for p in pts if p.location == "graphql"]
    assert gql, "a GraphQL envelope must yield graphql insertion points"
    assert "query" in {p.param for p in gql}             # the document itself is fuzzed
    assert any(p.param.startswith("variables.") for p in gql)   # and every variable leaf


def test_xml_body_stored_as_raw_string():
    bcap = BodyCapture()
    xml = '<order id="5"><item>apple</item></order>'
    _drive(bcap, FakeRequest("POST", "http://app.test/svc",
                             {"Content-Type": "application/xml"}, xml))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.xml_bodies == {"/svc": xml}               # RAW string, unchanged
    assert isinstance(res.xml_bodies["/svc"], str)


@pytest.mark.parametrize("ctype", ["text/xml", "application/xml", "application/soap+xml"])
def test_all_xml_soap_content_types_route_to_xml_bodies(ctype):
    bcap = BodyCapture()
    _drive(bcap, FakeRequest("POST", "http://app.test/svc", {"content-type": ctype},
                             "<a><b>1</b></a>"))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.xml_bodies == {"/svc": "<a><b>1</b></a>"}
    assert res.json_bodies == {}


# --------------------------------------------------------------------------- #
# to_check_metadata emits both keys (only when populated)
# --------------------------------------------------------------------------- #
def test_to_check_metadata_emits_both_keys_when_populated():
    bcap = BodyCapture()
    _drive(bcap, FakeRequest("POST", "http://app.test/api/x",
                             {"content-type": "application/json"}, '{"a": 1}'))
    _drive(bcap, FakeRequest("POST", "http://app.test/svc",
                             {"content-type": "text/xml"}, "<a><b>1</b></a>"))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    md = res.to_check_metadata()
    assert md["json_bodies"] == {"/api/x": {"a": 1}}
    assert md["xml_bodies"] == {"/svc": "<a><b>1</b></a>"}


def test_to_check_metadata_omits_keys_when_empty():
    # an SPA crawl that captured no bodies must not add the keys (keeps the overlay
    # identical to a static crawl's, as the import path also omits an empty map)
    md = CrawlResult(seed="http://app.test/").to_check_metadata()
    assert "json_bodies" not in md and "xml_bodies" not in md


# --------------------------------------------------------------------------- #
# end-to-end: captured bodies -> build_points yields json + graphql + xml points
# --------------------------------------------------------------------------- #
def test_end_to_end_build_points_from_captured_bodies():
    bcap = BodyCapture()
    _drive(bcap, FakeRequest("POST", "http://app.test/api/login",
                             {"content-type": "application/json"},
                             '{"user": "a", "nested": {"deep": "v"}}'))
    _drive(bcap, FakeRequest("POST", "http://app.test/graphql",
                             {"content-type": "application/json"},
                             '{"query": "mutation{ x }", "variables": {"y": 1}}'))
    _drive(bcap, FakeRequest("POST", "http://app.test/soap",
                             {"content-type": "application/soap+xml"},
                             '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                             '<soap:Body><getUser><id>7</id></getUser></soap:Body></soap:Envelope>'))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    pts = build_points(_ctx(res.to_check_metadata()), max_points=200)
    locations = {p.location for p in pts}
    assert {"json", "graphql", "xml"} <= locations
    # the SOAP body is fuzzed as text/xml (the fuzzer sets the right content-type)
    assert all(p.headers.get("Content-Type") == "text/xml"
               for p in pts if p.location == "xml")


# --------------------------------------------------------------------------- #
# bounding / de-dup
# --------------------------------------------------------------------------- #
def test_first_body_per_path_wins_on_collision():
    bcap = BodyCapture()
    # two POSTs to the same path-template -> first representative body is kept
    _drive(bcap, FakeRequest("POST", "http://app.test/api/users/1",
                             {"content-type": "application/json"}, '{"first": 1}'))
    _drive(bcap, FakeRequest("POST", "http://app.test/api/users/2",
                             {"content-type": "application/json"}, '{"second": 2}'))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {"/api/users/{id}": {"first": 1}}   # de-duped by template


def test_capture_is_bounded():
    bcap = BodyCapture()
    # distinct (non-numeric) path-templates so each is a separate entry, not a dup
    for i in range(_MAX_JSON_BODIES + 10):
        _drive(bcap, FakeRequest("POST", f"http://app.test/j/n{i}",
                                 {"content-type": "application/json"}, f'{{"n": {i}}}'))
    for i in range(_MAX_XML_BODIES + 10):
        _drive(bcap, FakeRequest("POST", f"http://app.test/x/n{i}",
                                 {"content-type": "application/xml"}, f"<n>{i}</n>"))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert len(res.json_bodies) == _MAX_JSON_BODIES      # capped, not unbounded
    assert len(res.xml_bodies) == _MAX_XML_BODIES


# --------------------------------------------------------------------------- #
# graceful degradation — never crash, never store the wrong thing
# --------------------------------------------------------------------------- #
def test_graceful_cases_never_crash_and_store_nothing():
    bcap = BodyCapture()
    cases = [
        ("GET", "http://app.test/a", {}, None),                               # no body
        ("POST", "http://app.test/b", {}, ""),                                # empty body
        ("POST", "http://app.test/c", {"content-type": "application/json"}, "not json"),  # malformed JSON
        ("POST", "http://app.test/d", {"content-type": "application/json"}, "[1,2,3]"),   # JSON array (not object)
        ("POST", "http://app.test/e", {"content-type": "text/plain"}, "hello"),           # unknown content-type
        ("POST", "http://app.test/f", {"content-type": "application/json"},
         '{"k": "' + "A" * (_MAX_BODY_BYTES + 1) + '"}'),                      # oversized -> skipped
    ]
    for method, url, headers, body in cases:
        _drive(bcap, FakeRequest(method, url, headers, body))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {} and res.xml_bodies == {}
    # and the hand-off over an empty capture raises nothing and yields no body points
    pts = build_points(_ctx(res.to_check_metadata()), max_points=200)
    assert not [p for p in pts if p.location in ("json", "graphql", "xml")]


def test_oversized_body_is_skipped_but_smaller_one_kept():
    bcap = BodyCapture()
    _drive(bcap, FakeRequest("POST", "http://app.test/big",
                             {"content-type": "application/json"},
                             '{"blob": "' + "A" * (_MAX_BODY_BYTES + 1) + '"}'))
    _drive(bcap, FakeRequest("POST", "http://app.test/ok",
                             {"content-type": "application/json"}, '{"small": 1}'))
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {"/ok": {"small": 1}}      # oversized dropped, normal kept


def test_bad_inputs_do_not_raise():
    bcap = BodyCapture()
    # odd/garbage inputs must degrade to no-ops, never raise
    bcap.observe_request(None, None, None, None)
    bcap.observe_request("POST", "http://app.test/x", "not-a-dict", 12345)   # body not str
    bcap.observe_request("POST", "http://app.test/y", {"content-type": object()}, '{"a":1}')
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert isinstance(res.json_bodies, dict) and isinstance(res.xml_bodies, dict)


# --------------------------------------------------------------------------- #
# passivity + privacy
# --------------------------------------------------------------------------- #
def test_capture_reads_only_documented_attrs_and_issues_no_request():
    bcap = BodyCapture()
    req = FakeRequest("POST", "http://app.test/api/x",
                      {"content-type": "application/json"}, '{"a": 1}')
    _drive(bcap, req)                                    # drives it the way on_request does
    res = CrawlResult(seed="http://app.test/")
    bcap.finalize(res)
    assert res.json_bodies == {"/api/x": {"a": 1}}
    # only the four documented attributes were ever read (FakeRequest raises on any
    # other access), proving the capture performs no response fetch / network I/O
    assert set(req.reads) == {"method", "url", "headers", "post_data"}


def test_never_logs_raw_body(caplog):
    bcap = BodyCapture(logger=logging.getLogger("body-cap-test"))
    secret = "s3cr3t-token-value-DO-NOT-LOG"
    with caplog.at_level(logging.INFO):
        _drive(bcap, FakeRequest("POST", "http://app.test/api/login",
                                 {"content-type": "application/json"},
                                 json.dumps({"password": secret})))
        _drive(bcap, FakeRequest("POST", "http://app.test/svc",
                                 {"content-type": "text/xml"},
                                 f"<cred>{secret}</cred>"))
    blob = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret not in blob                            # no raw body in any log line
    assert "path=" in blob and "ctype=" in blob          # only path + content-type logged


# --------------------------------------------------------------------------- #
# wiring: per-request Authorization Bearer is caught by the session/JWT capture
# --------------------------------------------------------------------------- #
def test_per_request_bearer_fed_to_session_capture():
    # the app's own XHR carries its own Authorization header (not the seed header);
    # on_request feeds those per-request headers to SessionCapture too.
    cap = SessionCapture()
    bcap = BodyCapture()
    tok = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "9"})
    _drive(bcap, FakeRequest("POST", "http://app.test/api/do",
                             {"authorization": f"Bearer {tok}",
                              "content-type": "application/json"}, '{"x": 1}'),
           cap=cap)
    res = CrawlResult(seed="http://app.test/")
    cap.finalize(res)
    bcap.finalize(res)
    assert [e["token"] for e in res.jwts] == [tok]       # per-request bearer captured
    assert res.json_bodies == {"/api/do": {"x": 1}}      # body captured on the same request


# --------------------------------------------------------------------------- #
# CRITICAL WIRING: the overlay carries the bodies all the way to ctx.extra and
# unions a SPA crawl's bodies into the static crawl (pentestiq.modules.web)
# --------------------------------------------------------------------------- #
def test_merge_crawl_unions_captured_bodies_first_wins():
    from pentestiq.modules.web import WebModule
    base = CrawlResult(seed="http://app.test/")                   # static crawl: no bodies
    base.json_bodies = {"/api/login": {"static": 1}}              # operator/earlier value
    spa = CrawlResult(seed="http://app.test/")
    spa.json_bodies = {"/api/login": {"spa": 2}, "/api/new": {"u": "a"}}
    spa.xml_bodies = {"/svc": "<a><b>1</b></a>"}
    WebModule._merge_crawl(base, spa)
    assert base.json_bodies == {"/api/login": {"static": 1}, "/api/new": {"u": "a"}}  # first wins
    assert base.xml_bodies == {"/svc": "<a><b>1</b></a>"}


def test_native_checks_overlay_delivers_bodies_to_ctx_extra(monkeypatch):
    # the selective overlay copy in _native_checks must carry json_bodies/xml_bodies
    # onto asset.metadata so build_context puts them on ctx.extra, where build_points
    # reads them. Stub the engine to capture the context it is handed.
    import pentestiq.checks as checks_pkg
    from pentestiq.models import Asset, AssetType
    from pentestiq.modules.web import WebModule

    captured: dict = {}

    class _StubEngine:
        def __init__(self, *a, **k):
            pass

        def run(self, cx):
            captured["extra"] = cx.extra
            return []

    monkeypatch.setattr(checks_pkg, "CheckEngine", _StubEngine)

    crawl = CrawlResult(seed="http://app.test/")
    crawl.json_bodies = {"/api/login": {"username": "a"}}
    crawl.xml_bodies = {"/svc": "<a><b>1</b></a>"}
    asset = Asset(type=AssetType.WEB, identifier="http://app.test/",
                  metadata={"base_url": "http://app.test/"})
    ctx = SimpleNamespace(asset=asset, extra={"crawl": crawl},
                          logger=logging.getLogger("wire-test"),
                          rate_limiter=None, control=None, note=lambda *a, **k: None)

    WebModule()._native_checks(ctx)

    assert captured["extra"].get("json_bodies") == {"/api/login": {"username": "a"}}
    assert captured["extra"].get("xml_bodies") == {"/svc": "<a><b>1</b></a>"}
    # and build_points, reading that exact ctx.extra, yields json + xml points
    pts = build_points(SimpleNamespace(base_url="http://app.test/", primary=None,
                                       extra=captured["extra"]), max_points=200)
    assert any(p.location == "json" for p in pts)
    assert any(p.location == "xml" for p in pts)
