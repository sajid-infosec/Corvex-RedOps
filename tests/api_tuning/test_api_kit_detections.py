"""Regression tests for the API-security coverage expansion v1.0.0.

Locks in the new JWT key-injection detections (jwk / jku / x5u header material,
`kid` injection, and active self-signed-JWK acceptance) and the SSRF body-field
injection, plus the false-positive guards (clean tokens and a secure API fire
nothing). Loopback only; no external tools, no network beyond 127.0.0.1.
"""
from __future__ import annotations

import os
import sys

import pytest

from pentestiq.checks import build_context
from pentestiq.checks.jwt_analyzer import JwtSecurityCheck, forge_jwk_rs256
from pentestiq.checks.oast_checks import BlindSsrfCheck
from pentestiq.models import Asset, AssetType

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools", "api_benchmark"))
import apibench_corpus as C


def _ctx(identities=None, meta_jwt=None, base="http://127.0.0.1:1", probe=None, oast=None,
         post_eps=None):
    meta = {"base_url": base, "identities": identities or [], "allow_active": True}
    if meta_jwt:
        meta["jwt"] = meta_jwt
    if probe:
        meta["jwt_probe_url"] = probe
    if post_eps:
        meta["post_url_endpoints"] = post_eps
    asset = Asset(type=AssetType.API, identifier=base, metadata=meta)
    return build_context(asset, oast=oast)


def _jwt_titles(identities=None, meta_jwt=None):
    ctx = _ctx(identities=identities, meta_jwt=meta_jwt)
    return " | ".join(f.title for f in JwtSecurityCheck().run(ctx))


# --------------------------------------------------------------- JWT passive
def test_jwk_header_detected():
    tok = C.make_jwt({"alg": "RS256", "jwk": {"kty": "RSA", "e": "AQAB", "n": "AA"}}, {"sub": "x"})
    assert "embedded key (jwk header)" in _jwt_titles(identities=[{"name": "a", "token": tok}])


def test_jku_header_detected():
    tok = C.make_jwt({"alg": "RS256", "jku": "https://evil.example/j.json"}, {"sub": "x"})
    assert "key set URL (jku header)" in _jwt_titles(identities=[{"name": "a", "token": tok}])


def test_x5u_header_detected():
    tok = C.make_jwt({"alg": "RS256", "x5u": "https://evil.example/c.pem"}, {"sub": "x"})
    assert "certificate URL (x5u header)" in _jwt_titles(identities=[{"name": "a", "token": tok}])


def test_kid_injection_detected():
    tok = C.make_jwt({"alg": "RS256", "kid": "../../../../etc/passwd"}, {"sub": "x"})
    assert "'kid' header contains injection" in _jwt_titles(identities=[{"name": "a", "token": tok}])


def test_clean_token_no_keyinjection_findings():
    tok = C.make_jwt({"alg": "HS256", "kid": "prod-1"}, {"sub": "x"})
    t = _jwt_titles(identities=[{"name": "a", "token": tok}])
    for bad in ("jwk", "jku", "x5u", "kid' header contains injection"):
        assert bad not in t


def test_forge_jwk_rs256_produces_token():
    tok, reason = forge_jwk_rs256({"sub": "x"})
    assert tok and tok.count(".") == 2, reason


# --------------------------------------------------------------- JWT active probe
def test_jwk_acceptance_vuln_vs_secure():
    vsrv, vbase = C.serve(vulnerable=True)
    ssrv, sbase = C.serve(vulnerable=False)
    try:
        vt = " | ".join(f.title for f in JwtSecurityCheck().run(
            _ctx(meta_jwt=C.VULN_META_JWT, base=vbase, probe="/me")))
        st = " | ".join(f.title for f in JwtSecurityCheck().run(
            _ctx(meta_jwt=C.CLEAN_META_JWT, base=sbase, probe="/me")))
    finally:
        vsrv.shutdown(); ssrv.shutdown()
    assert "ACCEPTS a self-signed embedded-JWK token" in vt
    assert "ACCEPTS a self-signed embedded-JWK token" not in st


# --------------------------------------------------------------- SSRF body-field
def test_ssrf_body_field_vuln_vs_secure():
    oast = C.OastStub()
    vsrv, vbase = C.serve(vulnerable=True)
    ssrv, sbase = C.serve(vulnerable=False)
    try:
        vt = " | ".join(f.title for f in BlindSsrfCheck().run(
            _ctx(base=vbase, oast=oast, post_eps=["/import"])))
        st = " | ".join(f.title for f in BlindSsrfCheck().run(
            _ctx(base=sbase, oast=oast, post_eps=["/import"])))
    finally:
        vsrv.shutdown(); ssrv.shutdown(); oast.shutdown()
    assert "Blind SSRF confirmed" in vt and "JSON body field" in vt
    assert "Blind SSRF confirmed" not in st


# --------------------------------------------------------------- full benchmark
def test_full_benchmark_recall_and_no_fp():
    try:
        import apibench
    except ImportError:
        pytest.skip("benchmark harness not installed next to tests")
    res = apibench.run()
    assert res["recall"] == 1.0, res["coverage"]["missed"]
    assert res["fp_count"] == 0, res["false_positives"]
