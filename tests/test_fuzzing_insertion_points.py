"""P2-7b: fuzzer insertion-point breadth — JSON body (incl. nested), cookies,
path segments, arbitrary headers, and multipart. Query/body/header-reflection
behaviour stays covered by test_fuzzing.py."""
from __future__ import annotations

import http.server
import json
import threading
from types import SimpleNamespace

import pytest

from pentestiq.fuzzing.engine import InjectionFuzzer, _json_set, _multipart
from pentestiq.fuzzing.points import InjectionPoint, build_points


# --------------------------------------------------------------------------- #
# echo server: returns a JSON summary of what it received
# --------------------------------------------------------------------------- #
class _Echo(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _echo(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode() if n else ""
        out = {"method": self.command, "path": self.path,
               "ctype": self.headers.get("Content-Type", ""),
               "cookie": self.headers.get("Cookie", ""),
               "xff": self.headers.get("X-Forwarded-For", ""), "body": body}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_GET = _echo
    do_POST = _echo


@pytest.fixture()
def echo():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()


def _sent(fz, point, value="PAYLOAD"):
    return json.loads(fz._send(point, value).text)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def test_json_set_creates_nested():
    assert _json_set({}, "a.b.c", 9) == {"a": {"b": {"c": 9}}}
    assert _json_set({"k": 1}, "k", 2) == {"k": 2}


def test_multipart_builds_rfc2388():
    body, ctype = _multipart({"a": "x", "b": "y"})
    assert ctype.startswith("multipart/form-data; boundary=")
    assert b'name="a"' in body and b"x" in body and b"y" in body


# --------------------------------------------------------------------------- #
# _send: each new location builds the right request
# --------------------------------------------------------------------------- #
def test_send_json_nested_preserves_siblings(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("POST", echo + "/api", "json", "user.name",
                                   body_template={"user": {"name": "x"}, "k": 1}))
    assert got["ctype"] == "application/json"
    doc = json.loads(got["body"])
    assert doc["user"]["name"] == "PAYLOAD" and doc["k"] == 1    # sibling kept


def test_send_cookie_merges_existing(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("GET", echo + "/", "cookie", "sid",
                                   headers={"Cookie": "a=1"}))
    assert got["cookie"] == "a=1; sid=PAYLOAD"


def test_send_path_substitutes_segment(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("GET", echo + "/u/1", "path", "seg2",
                                   path_template=echo + "/u/{FUZZ}"))
    assert got["path"] == "/u/PAYLOAD"


def test_send_path_url_encodes(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("GET", echo + "/u/1", "path", "seg2",
                                   path_template=echo + "/u/{FUZZ}"), value="a/b")
    assert got["path"] == "/u/a%2Fb"                            # traversal can't break out of the segment


def test_send_multipart(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("POST", echo + "/up", "multipart", "f",
                                   base_params={"g": "test"}))
    assert "multipart/form-data" in got["ctype"]
    assert "PAYLOAD" in got["body"] and 'name="g"' in got["body"]


def test_send_header(echo):
    fz = InjectionFuzzer()
    got = _sent(fz, InjectionPoint("GET", echo + "/", "header", "X-Forwarded-For"))
    assert got["xff"] == "PAYLOAD"


# --------------------------------------------------------------------------- #
# build_points: generation from metadata
# --------------------------------------------------------------------------- #
def _ctx(extra):
    return SimpleNamespace(base_url="http://t", primary=SimpleNamespace(headers={}), extra=extra)


def test_build_json_points_from_bodies():
    pts = build_points(_ctx({"json_bodies": {"/api/login": {"username": "a", "creds": {"pw": "b"}}}}),
                       max_points=200)
    jp = {p.param for p in pts if p.location == "json"}
    assert "username" in jp and "creds.pw" in jp               # nested leaf
    one = next(p for p in pts if p.location == "json")
    assert one.method == "POST" and one.body_template          # template carried for mutation


def test_build_json_from_api_post_form():
    pts = build_points(_ctx({"discovered_forms": [
        {"action": "/api/submit", "method": "POST", "inputs": ["title", "body"]}]}), max_points=200)
    assert {p.param for p in pts if p.location == "json"} == {"title", "body"}


def test_build_path_points_numeric_and_uuid():
    pts = build_points(_ctx({"params": {"/users/1/orders": ["sort"]},
                             "data_endpoints": ["/api/items/550e8400-e29b-41d4-a716-446655440000"]}),
                       max_points=200)
    paths = [p for p in pts if p.location == "path"]
    assert paths and all("{FUZZ}" in p.path_template for p in paths)
    assert any("/users/{FUZZ}/orders" in p.path_template for p in paths)
    assert any("/api/items/{FUZZ}" in p.path_template for p in paths)


def test_build_no_path_point_for_word_only_path():
    pts = build_points(_ctx({"data_endpoints": ["/about/team"]}), max_points=200)
    assert not [p for p in pts if p.location == "path"]        # no numeric/uuid segment


def test_build_cookie_points():
    pts = build_points(_ctx({"cookies": ["session", "theme"]}), max_points=200)
    assert {p.param for p in pts if p.location == "cookie"} == {"session", "theme"}


def test_build_header_points_on_api_endpoint():
    pts = build_points(_ctx({"data_endpoints": ["/api/orders"]}), max_points=200)
    hdrs = {p.param for p in pts if p.location == "header"}
    assert "X-Forwarded-For" in hdrs and "X-Original-URL" in hdrs
    assert all(p.guessed for p in pts if p.location == "header")


# --------------------------------------------------------------------------- #
# the query-reflection gate must not drop non-query guessed points
# --------------------------------------------------------------------------- #
def test_header_points_are_fuzzed_not_gated(echo):
    class Rec:
        name = "rec"
        def __init__(self):
            self.points = []
        def probe(self, send, point, baseline, ctx):
            self.points.append(point.location)
            send("x")
            return None
    rec = Rec()
    fz = InjectionFuzzer(detectors=[rec], max_points=20, max_requests=500)
    pts = [InjectionPoint("GET", echo + "/", "header", "X-Forwarded-For", guessed=True)]
    fz.run(pts, SimpleNamespace(control=None))
    assert "header" in rec.points                              # fuzzed despite guessed=True
