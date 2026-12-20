"""API security port: the JWT key-header leads, the bad-signature control in front of the forgery
probes, and the spec hand-off of URL-carrying POST/PUT operations to the out-of-band SSRF probe."""
from __future__ import annotations

import json
import os
import sys
import threading
from wsgiref.simple_server import WSGIRequestHandler, make_server

from pentestiq.checks import build_context
from pentestiq.checks.jwt_analyzer import JwtSecurityCheck
from pentestiq.checks.oast_checks import BlindSsrfCheck, _concretize
from pentestiq.integrations.openapi_tool import _record_surface
from pentestiq.models import Asset, AssetType, Confidence, Severity

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools", "api_benchmark"))
import apibench_corpus as C  # noqa: E402


def _ctx(identities=None, meta_jwt=None, base="http://127.0.0.1:1", probe=None, notes=None,
         active=True, oast=None):
    meta = {"base_url": base, "identities": identities or [], "allow_active": active}
    if meta_jwt:
        meta["jwt"] = meta_jwt
    if probe:
        meta["jwt_probe_url"] = probe
    asset = Asset(type=AssetType.API, identifier=base, metadata=meta)
    return build_context(asset, oast=oast, run_note=(notes.append if notes is not None else None))


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):
        pass


def _serve_open():
    """An endpoint that answers 200 whatever the token: it doesn't check tokens at all."""
    def app(environ, start):
        start("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']
    srv = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------------ passive key-header leads
def test_key_headers_are_leads_not_verdicts():
    hdrs = {"jwk": {"kty": "RSA", "e": "AQAB", "n": "AA"}, "jku": "https://k.example/j.json",
            "x5u": "https://k.example/c.pem", "x5c": ["MIIB"]}
    for name, value in hdrs.items():
        tok = C.make_jwt({"alg": "RS256", "kid": "k1", name: value}, {"sub": "x"})
        fs = [f for f in JwtSecurityCheck().run(_ctx(identities=[{"name": "a", "token": tok}]))
              if "own verification key" in f.title]
        assert len(fs) == 1, name
        f = fs[0]
        assert f.severity == (Severity.LOW if name == "x5c" else Severity.MEDIUM)
        assert f.confidence == Confidence.LOW
        assert f.rule_id == f"jwt:key-header:{name}"
        assert "probe" in (f.remediation or "").lower()


def test_kid_injection_has_a_stable_rule_id():
    tok = C.make_jwt({"alg": "RS256", "kid": "../../etc/passwd"}, {"sub": "x"})
    fs = [f for f in JwtSecurityCheck().run(_ctx(identities=[{"name": "a", "token": tok}]))
          if "'kid' header" in f.title]
    assert [f.rule_id for f in fs] == ["jwt:kid-injection"]


# ------------------------------------------------------------------ bad-signature control
def test_forgery_probes_skip_an_endpoint_that_does_not_check_tokens():
    srv, base = _serve_open()
    notes: list[str] = []
    try:
        titles = [f.title for f in JwtSecurityCheck().run(
            _ctx(meta_jwt=C.CLEAN_META_JWT, base=base, probe="/me", notes=notes))]
    finally:
        srv.shutdown()
    assert not any("ACCEPTS" in t for t in titles), titles
    assert notes and "doesn't check tokens" in notes[0]


def test_forgery_probes_still_run_where_tokens_are_checked():
    vsrv, vbase = C.serve(vulnerable=True)
    ssrv, sbase = C.serve(vulnerable=False)
    notes: list[str] = []
    try:
        vt = [f.title for f in JwtSecurityCheck().run(_ctx(meta_jwt=C.VULN_META_JWT, base=vbase, probe="/me",
                                                           notes=notes))]
        st = [f.title for f in JwtSecurityCheck().run(_ctx(meta_jwt=C.CLEAN_META_JWT, base=sbase, probe="/me",
                                                           notes=notes))]
    finally:
        vsrv.shutdown(); ssrv.shutdown()
    assert any("self-signed embedded-JWK" in t for t in vt)
    assert any("alg:none" in t for t in vt)                # the lab verifier accepts unsigned too
    assert not any("ACCEPTS" in t for t in st)
    assert notes == []


def test_probe_url_may_be_absolute():
    vsrv, vbase = C.serve(vulnerable=True)
    try:
        vt = [f.title for f in JwtSecurityCheck().run(
            _ctx(meta_jwt=C.VULN_META_JWT, base="http://127.0.0.1:1", probe=vbase + "/me"))]
    finally:
        vsrv.shutdown()
    assert any("self-signed embedded-JWK" in t for t in vt)


# ------------------------------------------------------------------ spec hand-off to the SSRF probe
_SPEC3 = {
    "openapi": "3.0.0", "servers": [{"url": "http://127.0.0.1:9/api"}],
    "components": {"schemas": {
        "Import": {"type": "object", "properties": {"source": {"type": "string", "format": "uri"},
                                                    "note": {"type": "string"}}},
        "Base": {"type": "object", "properties": {"avatarUrl": {"type": "string"}}},
    }},
    "paths": {
        "/import": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Import"}}}}}},
        "/profile/{userId}": {"put": {"requestBody": {"content": {"application/json": {
            "schema": {"allOf": [{"$ref": "#/components/schemas/Base"},
                                 {"properties": {"name": {"type": "string"},
                                                 "imageCount": {"type": "integer"}}}]}}}}}},
        "/hooks/{id}/delete": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"properties": {"callback_url": {"type": "string"}}}}}}}},
        "/accounts/{id}": {"post": {"operationId": "closeAccount", "requestBody": {"content": {
            "application/json": {"schema": {"properties": {"webhook": {"type": "string"}}}}}}}},
        "/fetch": {"get": {"parameters": [{"name": "url", "in": "query"}]}},
        "/notes": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"properties": {"text": {"type": "string"}}}}}}}},
    },
}


def test_url_carrying_writes_are_handed_to_the_ssrf_probe():
    asset = Asset(type=AssetType.API, identifier="http://127.0.0.1:9/api", metadata={})
    _record_surface(asset, json.loads(json.dumps(_SPEC3)), None)
    eps = asset.metadata.get("post_url_endpoints")
    assert eps == [
        {"method": "POST", "path": "http://127.0.0.1:9/api/import", "fields": ["source"]},
        {"method": "PUT", "path": "http://127.0.0.1:9/api/profile/{userId}", "fields": ["avatarUrl"]},
    ]


def test_swagger2_body_parameter_and_existing_entries_kept():
    spec = {"swagger": "2.0", "host": "127.0.0.1:9", "basePath": "/v1", "schemes": ["http"],
            "paths": {"/feeds": {"post": {"parameters": [
                {"in": "body", "name": "b", "schema": {"properties": {"feed": {"type": "string"}}}}]}}}}
    asset = Asset(type=AssetType.API, identifier="http://127.0.0.1:9/v1",
                  metadata={"post_url_endpoints": ["/import"]})
    _record_surface(asset, spec, None)
    assert asset.metadata["post_url_endpoints"] == [
        "/import", {"method": "POST", "path": "http://127.0.0.1:9/v1/feeds", "fields": ["feed"]}]


def test_templated_paths_are_made_concrete():
    assert _concretize("/users/{userId}/import/{id}") == "/users/1/import/1"


def test_ssrf_probe_stays_off_without_active_mode_or_collaborator():
    oast = C.OastStub()
    try:
        assert not BlindSsrfCheck().applicable(_ctx(active=False, oast=oast))
        assert not BlindSsrfCheck().applicable(_ctx(active=True, oast=None))
        assert BlindSsrfCheck().applicable(_ctx(active=True, oast=oast))
    finally:
        oast.shutdown()


def test_spec_entry_drives_the_body_probe_end_to_end():
    oast = C.OastStub()
    vsrv, vbase = C.serve(vulnerable=True)
    try:
        spec = {"openapi": "3.0.0", "servers": [{"url": vbase}], "paths": {"/import": {"post": {
            "requestBody": {"content": {"application/json": {"schema": {"properties": {
                "logo_url": {"type": "string"}}}}}}}}}}
        asset = Asset(type=AssetType.API, identifier=vbase, metadata={"allow_active": True, "base_url": vbase,
                                                                      "oast_wait": 0.5})
        _record_surface(asset, spec, None)
        titles = [f.title for f in BlindSsrfCheck().run(build_context(asset, oast=oast))]
    finally:
        vsrv.shutdown(); oast.shutdown()
    assert any("JSON body field 'logo_url' on POST" in t for t in titles), titles
