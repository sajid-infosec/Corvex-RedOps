"""Fuzzer insertion-point depth — GraphQL, XML/SOAP, JWT claims, HTTP parameter
pollution, deeply-nested JSON keys + array elements, matrix URL params, and
URL-encoded nested form values.

These extend the breadth covered by test_fuzzing_insertion_points.py (JSON body,
cookies, path segments, headers, multipart). Every new kind must:

  * yield the expected InjectionPoint records (name, location/kind, original
    value) from a crafted request body/URL,
  * stay bounded (a cap on points per request), and
  * yield nothing — never crash — on malformed input.

Pure parsing of request fixtures; the _send tests drive a local echo server. No
network target, so the whole module runs under ``-m "not live"``.
"""
from __future__ import annotations

import base64
import http.server
import json
import threading
from types import SimpleNamespace

import pytest

from pentestiq.fuzzing.engine import InjectionFuzzer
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
               "auth": self.headers.get("Authorization", ""), "body": body}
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


def _sent(point, value="PAYLOAD"):
    return json.loads(InjectionFuzzer()._send(point, value).text)


def _ctx(extra):
    return SimpleNamespace(base_url="http://t", primary=SimpleNamespace(headers={}), extra=extra)


def _jwt(header: dict, payload: dict, signature: str = "SIGSIG") -> str:
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg(header)}.{seg(payload)}.{signature}"


def _b64url(seg: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


# =========================================================================== #
# GraphQL (POST query/variables JSON)
# =========================================================================== #
def test_build_graphql_query_and_variable_points():
    gql = {"query": "query($id:ID!){user(id:$id){name}}", "variables": {"id": "1", "ids": [9, 8]}}
    pts = build_points(_ctx({"json_bodies": {"/graphql": gql}}), max_points=200)
    gp = {p.param: p for p in pts if p.location == "graphql"}
    assert set(gp) == {"query", "variables.id", "variables.ids.0", "variables.ids.1"}
    assert gp["query"].original == gql["query"]            # original value carried
    assert gp["variables.ids.1"].original == "8"           # array element reached
    assert gp["variables.id"].method == "POST" and gp["variables.id"].body_template["query"]


def test_build_graphql_is_not_also_emitted_as_plain_json():
    gql = {"query": "{me{id}}", "variables": {"id": "1"}}
    pts = build_points(_ctx({"json_bodies": {"/graphql": gql}}), max_points=200)
    assert [p for p in pts if p.location == "json"] == []  # no duplicate json points


def test_build_graphql_collapses_operation_fragment_key():
    gql = {"query": "mutation{login}", "variables": {}}
    pts = build_points(_ctx({"json_bodies": {"/graphql#mutation": gql}}), max_points=200)
    gp = [p for p in pts if p.location == "graphql"]
    assert gp and gp[0].url.endswith("/graphql") and "#" not in gp[0].url


def test_build_graphql_malformed_yields_none():
    # query is not a string -> not a GraphQL envelope; must not raise
    pts = build_points(_ctx({"json_bodies": {"/g": {"query": {"nested": 1}}}}), max_points=200)
    assert [p for p in pts if p.location == "graphql"] == []


def test_send_graphql_variable_preserves_envelope(echo):
    gql = {"query": "query($id:ID!){u(id:$id){n}}", "variables": {"id": "1"}}
    got = _sent(InjectionPoint("POST", echo + "/graphql", "graphql", "variables.id", body_template=gql))
    assert got["ctype"] == "application/json"
    doc = json.loads(got["body"])
    assert doc["variables"]["id"] == "PAYLOAD" and doc["query"] == gql["query"]


def test_send_graphql_query_document(echo):
    gql = {"query": "{me{id}}", "variables": {"id": "1"}}
    got = _sent(InjectionPoint("POST", echo + "/graphql", "graphql", "query", body_template=gql))
    doc = json.loads(got["body"])
    assert doc["query"] == "PAYLOAD" and doc["variables"]["id"] == "1"   # sibling kept


# =========================================================================== #
# deeply-nested JSON keys + array elements / indices
# =========================================================================== #
def test_build_json_reaches_array_elements():
    body = {"tags": ["x", "y"], "user": {"roles": ["admin"]}}
    pts = build_points(_ctx({"json_bodies": {"/api/x": body}}), max_points=200)
    jp = {p.param for p in pts if p.location == "json"}
    assert {"tags.0", "tags.1", "user.roles.0"} <= jp      # indices + deep nesting


def test_send_json_array_index_sets_element(echo):
    got = _sent(InjectionPoint("POST", echo + "/api", "json", "items.0",
                               body_template={"items": ["a", "b"]}))
    doc = json.loads(got["body"])
    assert doc["items"] == ["PAYLOAD", "b"]                 # index 0 set, sibling kept


def test_send_json_nested_array_of_objects(echo):
    got = _sent(InjectionPoint("POST", echo + "/api", "json", "rows.1.name",
                               body_template={"rows": [{"name": "a"}, {"name": "b"}]}))
    doc = json.loads(got["body"])
    assert doc["rows"][1]["name"] == "PAYLOAD" and doc["rows"][0]["name"] == "a"


# =========================================================================== #
# XML / SOAP body element text + attributes
# =========================================================================== #
def test_build_xml_text_and_attribute_points():
    xml = '<order id="5"><item>apple</item><qty>3</qty></order>'
    pts = build_points(_ctx({"xml_bodies": {"/svc": xml}}), max_points=200)
    xp = {p.param: p for p in pts if p.location == "xml"}
    assert set(xp) == {"/order@id", "/order/item#text", "/order/qty#text"}
    assert xp["/order@id"].original == "5"                  # attribute value
    assert xp["/order/item#text"].original == "apple"       # element text
    assert "{FUZZ}" in xp["/order/item#text"].path_template


def test_build_soap_sets_text_xml_content_type():
    soap = ('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            '<soap:Body><getUser><id>7</id></getUser></soap:Body></soap:Envelope>')
    pts = build_points(_ctx({"xml_bodies": {"/svc": soap}}), max_points=200)
    xp = [p for p in pts if p.location == "xml"]
    assert xp and all(p.headers.get("Content-Type") == "text/xml" for p in xp)


def test_build_xml_malformed_yields_none():
    pts = build_points(_ctx({"xml_bodies": {"/x": "<a><b></a>", "/y": None, "/z": ""}}), max_points=200)
    assert [p for p in pts if p.location == "xml"] == []    # not well-formed -> nothing, no crash


def test_send_xml_injects_text_and_keeps_document(echo):
    tmpl = '<order id="5"><item>{FUZZ}</item></order>'
    got = _sent(InjectionPoint("POST", echo + "/x", "xml", "/order/item#text",
                               path_template=tmpl, headers={"Content-Type": "application/xml"}))
    assert got["ctype"] == "application/xml"
    assert got["body"] == '<order id="5"><item>PAYLOAD</item></order>'


def test_send_xml_escapes_payload_to_stay_well_formed(echo):
    tmpl = '<order><item>{FUZZ}</item></order>'
    got = _sent(InjectionPoint("POST", echo + "/x", "xml", "/order/item#text", path_template=tmpl),
                value="<b>&'\"")
    assert "&lt;b&gt;" in got["body"] and "<b>" not in got["body"]   # no raw breakout


# =========================================================================== #
# JWT claims (tamper-only; header + payload positions)
# =========================================================================== #
def test_build_jwt_marks_header_and_payload_claims():
    tok = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "123", "role": "user"})
    pts = build_points(_ctx({"jwt": tok}), max_points=200)
    jp = {p.param: p for p in pts if p.location == "jwt"}
    assert set(jp) == {"header.alg", "header.typ", "payload.sub", "payload.role"}
    assert jp["payload.role"].original == "user" and jp["header.alg"].original == "HS256"
    assert jp["payload.role"].body_template["token"] == tok


def test_build_jwt_from_structured_cookie_carrier():
    tok = _jwt({"alg": "none"}, {"admin": False})
    pts = build_points(_ctx({"jwts": [{"url": "/account", "carrier": "cookie",
                                       "name": "session", "token": tok}]}), max_points=200)
    jp = [p for p in pts if p.location == "jwt"]
    assert jp and all(p.body_template["carrier"] == "cookie" for p in jp)
    assert any(p.param == "payload.admin" for p in jp)


@pytest.mark.parametrize("bad", ["abc", "not.a.jwt", "", "x.y.z"])
def test_build_jwt_malformed_yields_none(bad):
    pts = build_points(_ctx({"jwt": bad}), max_points=200)
    assert [p for p in pts if p.location == "jwt"] == []    # undecodable -> nothing, no crash


def test_send_jwt_tampers_claim_but_keeps_original_signature(echo):
    tok = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "123", "role": "user"}, signature="ORIGSIG")
    got = _sent(InjectionPoint("GET", echo + "/", "jwt", "payload.role",
                               body_template={"token": tok, "carrier": "header",
                                              "name": "Authorization"}), value="admin")
    assert got["auth"].startswith("Bearer ")
    sent_tok = got["auth"].split(" ", 1)[1]
    h, p, sig = sent_tok.split(".")
    assert _b64url(p)["role"] == "admin"                    # claim tampered
    assert _b64url(h) == {"alg": "HS256", "typ": "JWT"}     # header untouched
    assert sig == "ORIGSIG"                                 # signature NOT re-signed


def test_send_jwt_cookie_carrier_sets_cookie(echo):
    tok = _jwt({"alg": "HS256"}, {"sub": "1"})
    got = _sent(InjectionPoint("GET", echo + "/", "jwt", "payload.sub",
                               body_template={"token": tok, "carrier": "cookie", "name": "jwt"}),
                value="9")
    assert got["cookie"].startswith("jwt=")
    assert _b64url(got["cookie"].split("=", 1)[1].split(".")[1])["sub"] == "9"


# =========================================================================== #
# HTTP parameter pollution (duplicate query / body param names)
# =========================================================================== #
def test_build_hpp_points_from_forms():
    pts = build_points(_ctx({"discovered_forms": [
        {"action": "/api/search", "method": "GET", "inputs": ["q", "lang"]},
        {"action": "/api/save", "method": "POST", "inputs": ["name"]}]}), max_points=200)
    hp = {(p.param, p.method) for p in pts if p.location == "hpp"}
    assert ("q", "GET") in hp and ("name", "POST") in hp


def test_send_hpp_duplicates_query_param(echo):
    got = _sent(InjectionPoint("GET", echo + "/s", "hpp", "id", original="orig",
                               base_params={"keep": "k"}))
    assert got["path"].count("id=") == 2
    assert "id=orig" in got["path"] and "id=PAYLOAD" in got["path"] and "keep=k" in got["path"]


def test_send_hpp_duplicates_body_param(echo):
    got = _sent(InjectionPoint("POST", echo + "/s", "hpp", "id", original="orig"))
    assert got["ctype"].startswith("application/x-www-form-urlencoded")
    assert got["body"].count("id=") == 2 and "id=orig" in got["body"] and "id=PAYLOAD" in got["body"]


# =========================================================================== #
# matrix URL parameters (;k=v)
# =========================================================================== #
def test_build_matrix_points_from_paths():
    pts = build_points(_ctx({"params": {"/store/order;id=12;type=foo/items": ["x"]}}), max_points=200)
    mp = {p.param: p for p in pts if p.location == "matrix"}
    assert set(mp) == {"id", "type"}
    assert mp["id"].original == "12" and "{FUZZ}" in mp["id"].path_template


def test_build_matrix_none_without_semicolon():
    pts = build_points(_ctx({"data_endpoints": ["/store/order/items"]}), max_points=200)
    assert [p for p in pts if p.location == "matrix"] == []


def test_send_matrix_substitutes_value_keeps_siblings(echo):
    got = _sent(InjectionPoint("GET", echo + "/o;id=1;t=foo/i", "matrix", "id",
                               path_template=echo + "/o;id={FUZZ};t=foo/i"))
    assert got["path"] == "/o;id=PAYLOAD;t=foo/i"


# =========================================================================== #
# URL-encoded nested form values (a[b][c]=)
# =========================================================================== #
def test_build_nested_form_bracket_points():
    body = {"user": {"name": "a", "addr": {"zip": "1"}}, "tags": ["t1"]}
    pts = build_points(_ctx({"json_bodies": {"/form": body}}), max_points=200)
    bp = {p.param: p for p in pts if p.location == "body"}
    assert {"user[name]", "user[addr][zip]", "tags[0]"} <= set(bp)
    assert bp["user[addr][zip]"].original == "1"


def test_build_nested_form_skips_flat_body():
    pts = build_points(_ctx({"json_bodies": {"/flat": {"a": "1", "b": "2"}}}), max_points=200)
    assert not [p for p in pts if p.location == "body" and "[" in p.param]


def test_send_nested_form_bracket_encodes(echo):
    got = _sent(InjectionPoint("POST", echo + "/f", "body", "a[b][c]",
                               base_params={"a[b][d]": "y"}))
    assert "a%5Bb%5D%5Bc%5D=PAYLOAD" in got["body"] and "a%5Bb%5D%5Bd%5D=y" in got["body"]


# =========================================================================== #
# bounded + graceful across all kinds
# =========================================================================== #
def test_counts_stay_bounded_per_request():
    big_vars = {f"v{i}": str(i) for i in range(50)}
    big_xml = "<root>" + "".join(f"<n{i}>{i}</n{i}>" for i in range(50)) + "</root>"
    big_claims = {f"c{i}": i for i in range(50)}
    many_matrix = "/p" + "".join(f";k{i}={i}" for i in range(50)) + "/x"
    pts = build_points(_ctx({
        "json_bodies": {"/graphql": {"query": "{x}", "variables": big_vars},
                        "/form": {"deep": big_vars}},
        "xml_bodies": {"/svc": big_xml},
        "jwt": _jwt({"alg": "HS256"}, big_claims),
        "params": {many_matrix: ["z"]},
    }), max_points=1000)
    by = lambda loc: len([p for p in pts if p.location == loc])
    assert by("graphql") <= 20
    assert by("xml") <= 20
    assert by("jwt") <= 20
    assert by("matrix") <= 10
    assert by("body") <= 16                                 # nested-form cap


def test_malformed_inputs_never_crash():
    # wrong types everywhere: build_points must return without raising
    pts = build_points(_ctx({
        "json_bodies": {"/g": 123, "/h": [1, 2], "/i": {"query": 5}},
        "xml_bodies": {"/x": 42, "/y": "<broken>"},
        "jwt": 999,
        "jwts": ["nope", {"token": 123}, {"no_token": 1}],
        "params": {"/a;=novalue;": ["q"]},
    }), max_points=200)
    assert isinstance(pts, list)                            # no exception, usable result
