"""G-depth: proof-of-exploit validators for web-misconfiguration classes the platform
*detects* but could not previously *validate* — CORS credential reflection, host-header
injection (active/gated), GraphQL introspection and clickjacking.

For every new validator this file asserts the same contract the existing validators keep:

* it CONFIRMS on a crafted-vulnerable fake-HTTP fixture -> the finding flips to VALIDATED
  with a safe curl + transcript proof (and, where meaningful, an impact line);
* it stays suspected (INCONCLUSIVE) or dismisses a false positive (NOT_EXPLOITABLE) on a
  safe fixture;
* the active host-header validator is a no-op unless active testing is authorized, and is
  recorded INTRUSIVE when it runs;
* it degrades gracefully — INCONCLUSIVE, never a crash — when the transport can't carry the
  probe (a limited/offline client) or the target errors.

Injected fake transports only: non-live, no network, no OAST required (these validators make
target-only requests, so they honor PENTESTIQ_INTEL_OFFLINE inherently).
"""
from __future__ import annotations

import pytest

from pentestiq.models import Asset, AssetType, Finding, Evidence
from pentestiq.models.enums import FindingStatus, ValidationMethod, ValidationResult
from pentestiq.validators.base import HttpClient, HttpResponse
from pentestiq.validators import (
    ValidationEngine, ValidationPlanner, ALL_WEB_VALIDATORS,
    CorsMisconfigValidator, HostHeaderInjectionValidator,
    GraphQLIntrospectionValidator, ClickjackingValidator,
)

URL = "http://127.0.0.1:8181/app"
ASSET = Asset(type=AssetType.WEB, identifier="http://127.0.0.1:8181/")


def finding(title, category="A05:2021", url=URL):
    return Finding(asset=ASSET, title=title, category=category, location=url,
                   source_tools=["checks"], rule_id="d",
                   evidence=[Evidence(type="http", ref=url)])


def R(status=200, text="", headers=None, url=URL):
    return HttpResponse(status=status, text=text, elapsed_ms=3.0, url=url, headers=headers or {})


class FakeHttp(HttpClient):
    """Transport driven by per-capability handlers. A handler left None makes that
    capability raise NotImplementedError — a limited/offline client that the validator
    must degrade against rather than crash."""
    def __init__(self, *, get_fn=None, headers_fn=None, raw_fn=None):
        self._get, self._headers, self._raw = get_fn, headers_fn, raw_fn

    def get(self, url, params=None):
        if self._get is None:
            raise NotImplementedError
        return self._get(url)

    def get_with_headers(self, url, params=None, headers=None):
        if self._headers is None:
            raise NotImplementedError
        return self._headers(url, headers or {})

    def post_raw(self, url, body, content_type):
        if self._raw is None:
            raise NotImplementedError
        return self._raw(url, body, content_type)


class Boom(FakeHttp):
    """Every capability raises a transport error — a dead/offline target."""
    def get(self, url, params=None):
        raise ConnectionError("network unreachable")

    def get_with_headers(self, url, params=None, headers=None):
        raise ConnectionError("network unreachable")

    def post_raw(self, url, body, content_type):
        raise ConnectionError("network unreachable")


# ============================================================ CORS credential reflection
def _cors_reflect(creds: bool):
    def h(url, headers):
        origin = headers.get("Origin", "")
        hdrs = {"Access-Control-Allow-Origin": origin}
        if creds:
            hdrs["Access-Control-Allow-Credentials"] = "true"
        return R(headers=hdrs)
    return h


def test_cors_confirmed_with_credentials():
    out = CorsMisconfigValidator().validate(
        finding("CORS reflects arbitrary external origin with credentials", "API8:2023"),
        FakeHttp(headers_fn=_cors_reflect(creds=True)))
    assert out.result == ValidationResult.CONFIRMED
    assert "credential" in out.evidence_desc.lower() and out.impact and out.proof_response is not None


def test_cors_confirmed_without_credentials_is_arbitrary_trust():
    out = CorsMisconfigValidator().validate(
        finding("Cross-origin resource sharing: arbitrary origin trusted", "API8:2023"),
        FakeHttp(headers_fn=_cors_reflect(creds=False)))
    assert out.result == ValidationResult.CONFIRMED and "arbitrary" in out.evidence_desc.lower()


def test_cors_wildcard_with_credentials_is_dismissed():
    # the classic false positive: a wildcard ACAO cannot carry credentials in a browser
    def h(url, headers):
        return R(headers={"Access-Control-Allow-Origin": "*",
                          "Access-Control-Allow-Credentials": "true"})
    out = CorsMisconfigValidator().validate(finding("CORS", "API8:2023"), FakeHttp(headers_fn=h))
    assert out.result == ValidationResult.NOT_EXPLOITABLE and "wildcard" in out.notes.lower()


def test_cors_fixed_allowlist_origin_is_dismissed():
    def h(url, headers):
        return R(headers={"Access-Control-Allow-Origin": "https://trusted.example"})
    out = CorsMisconfigValidator().validate(finding("CORS", "API8:2023"), FakeHttp(headers_fn=h))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_cors_degrades_when_client_cannot_send_origin():
    out = CorsMisconfigValidator().validate(finding("CORS", "API8:2023"), FakeHttp())  # no headers_fn
    assert out.result == ValidationResult.INCONCLUSIVE


def test_cors_degrades_on_network_error():
    out = CorsMisconfigValidator().validate(finding("CORS", "API8:2023"), Boom())
    assert out.result == ValidationResult.INCONCLUSIVE


def test_cors_engine_validates_with_curl_and_transcript_showing_origin():
    f = finding("CORS reflects arbitrary external origin with credentials", "API8:2023")
    ValidationEngine([CorsMisconfigValidator()], FakeHttp(headers_fn=_cors_reflect(creds=True))).validate([f])
    assert f.status == FindingStatus.VALIDATED and f.validation.method == ValidationMethod.SAFE
    types = [e.type for e in f.evidence]
    assert "poc" in types and "transcript" in types and "impact" in types
    poc = next(e for e in f.evidence if e.type == "poc")
    assert "Origin:" in poc.description      # the spoofed Origin appears in the safe curl proof


# ============================================================ host-header injection (active)
def _hh_location(url, headers):
    marker = headers.get("Host") or headers.get("X-Forwarded-Host")
    return R(status=302, headers={"Location": f"https://{marker}/reset"})


def _hh_body(url, headers):
    marker = headers.get("Host") or headers.get("X-Forwarded-Host")
    return R(text=f'<a href="https://{marker}/home">home</a>')


def test_host_header_confirmed_via_location():
    out = HostHeaderInjectionValidator().validate(
        finding("Host header injection via Host"), FakeHttp(headers_fn=_hh_location))
    assert out.result == ValidationResult.CONFIRMED and out.proof_response is not None
    assert "location" in out.evidence_desc.lower()


def test_host_header_confirmed_via_body():
    out = HostHeaderInjectionValidator().validate(
        finding("Host header injection via X-Forwarded-Host"), FakeHttp(headers_fn=_hh_body))
    assert out.result == ValidationResult.CONFIRMED and out.impact


def test_host_header_dismissed_when_not_reflected():
    out = HostHeaderInjectionValidator().validate(
        finding("Host header injection via Host"),
        FakeHttp(headers_fn=lambda u, h: R(text="<html>static</html>")))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_host_header_is_a_no_op_when_active_gate_is_off():
    f = finding("Host header injection via Host")
    ValidationEngine([HostHeaderInjectionValidator()], FakeHttp(headers_fn=_hh_location),
                     allow_active=False).validate([f])
    assert f.validation.attempted is False and f.status == FindingStatus.DETECTED


def test_host_header_runs_and_is_intrusive_when_authorized():
    f = finding("Host header injection via Host")
    ValidationEngine([HostHeaderInjectionValidator()], FakeHttp(headers_fn=_hh_location),
                     allow_active=True).validate([f])
    assert f.status == FindingStatus.VALIDATED and f.validation.method == ValidationMethod.INTRUSIVE


def test_host_header_degrades_when_client_cannot_send_host():
    out = HostHeaderInjectionValidator().validate(finding("Host header injection via Host"), FakeHttp())
    assert out.result == ValidationResult.INCONCLUSIVE


def test_host_header_degrades_on_network_error():
    out = HostHeaderInjectionValidator().validate(finding("Host header injection via Host"), Boom())
    assert out.result == ValidationResult.INCONCLUSIVE


# ============================================================ GraphQL introspection
def _gql_schema(url, body, ctype):
    assert ctype == "application/json" and "__schema" in body   # the validator asks for the schema
    return R(text='{"data":{"__schema":{"queryType":{"name":"Query"},'
                  '"mutationType":{"name":"Mutation"},"types":[{"name":"User"}]}}}')


def test_graphql_introspection_confirmed():
    out = GraphQLIntrospectionValidator().validate(
        finding("GraphQL introspection enabled", "API9:2023"), FakeHttp(raw_fn=_gql_schema))
    assert out.result == ValidationResult.CONFIRMED and "__schema" in out.evidence_desc
    assert out.impact and out.proof_response is not None


def test_graphql_introspection_disabled_is_dismissed():
    out = GraphQLIntrospectionValidator().validate(
        finding("GraphQL introspection enabled", "API9:2023"),
        FakeHttp(raw_fn=lambda u, b, c: R(text='{"errors":[{"message":"GraphQL introspection is disabled"}]}')))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_graphql_non_graphql_response_is_inconclusive():
    out = GraphQLIntrospectionValidator().validate(
        finding("GraphQL endpoint exposure", "API9:2023"),
        FakeHttp(raw_fn=lambda u, b, c: R(text="<html>not a graphql endpoint</html>")))
    assert out.result == ValidationResult.INCONCLUSIVE


def test_graphql_degrades_without_raw_post():
    out = GraphQLIntrospectionValidator().validate(
        finding("GraphQL introspection enabled", "API9:2023"), FakeHttp())  # no raw_fn
    assert out.result == ValidationResult.INCONCLUSIVE


def test_graphql_degrades_on_network_error():
    out = GraphQLIntrospectionValidator().validate(
        finding("GraphQL introspection enabled", "API9:2023"), Boom())
    assert out.result == ValidationResult.INCONCLUSIVE


def test_graphql_engine_validates_with_transcript():
    f = finding("GraphQL introspection enabled", "API9:2023")
    ValidationEngine([GraphQLIntrospectionValidator()], FakeHttp(raw_fn=_gql_schema)).validate([f])
    assert f.status == FindingStatus.VALIDATED
    assert any(e.type == "transcript" for e in f.evidence) and any(e.type == "poc" for e in f.evidence)


# ============================================================ clickjacking
def test_clickjacking_confirmed_when_no_frame_protection():
    out = ClickjackingValidator().validate(
        finding("Page is framable (no X-Frame-Options / frame-ancestors) — clickjacking"),
        FakeHttp(get_fn=lambda u: R(headers={})))
    assert out.result == ValidationResult.CONFIRMED and out.impact and out.proof_response is not None


def test_clickjacking_confirmed_on_permissive_frame_ancestors():
    out = ClickjackingValidator().validate(
        finding("CSP frame-ancestors allows any origin (clickjacking)"),
        FakeHttp(get_fn=lambda u: R(headers={"Content-Security-Policy": "default-src 'self'; frame-ancestors *"})))
    assert out.result == ValidationResult.CONFIRMED


def test_clickjacking_dismissed_with_xframe_deny():
    out = ClickjackingValidator().validate(
        finding("Clickjacking / frame protection"),
        FakeHttp(get_fn=lambda u: R(headers={"X-Frame-Options": "DENY"})))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_clickjacking_dismissed_with_restrictive_frame_ancestors():
    out = ClickjackingValidator().validate(
        finding("Clickjacking / frame protection"),
        FakeHttp(get_fn=lambda u: R(headers={"Content-Security-Policy": "frame-ancestors 'self'"})))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_clickjacking_degrades_on_network_error():
    out = ClickjackingValidator().validate(finding("Clickjacking / frame protection"), Boom())
    assert out.result == ValidationResult.INCONCLUSIVE


def test_clickjacking_inconclusive_without_response():
    out = ClickjackingValidator().validate(
        finding("Clickjacking / frame protection"), FakeHttp(get_fn=lambda u: R(status=0)))
    assert out.result == ValidationResult.INCONCLUSIVE


# ============================================================ registry / planner integration
def test_depth_validators_are_registered_in_the_shared_engine():
    names = {v().name for v in ALL_WEB_VALIDATORS}
    assert {"cors-misconfig", "host-header-injection",
            "graphql-introspection", "clickjacking"} <= names


def test_planner_classifies_depth_validators():
    planner = ValidationPlanner(validators=[v() for v in ALL_WEB_VALIDATORS])
    safe = planner.plan_one(finding("CORS reflects arbitrary origin with credentials", "API8:2023"))
    assert safe.method == "safe" and safe.auto is True and safe.validator == "cors-misconfig"
    gj = planner.plan_one(finding("GraphQL introspection enabled", "API9:2023"))
    assert gj.method == "safe" and gj.validator == "graphql-introspection"
    cj = planner.plan_one(finding("Page is framable — clickjacking"))
    assert cj.method == "safe" and cj.validator == "clickjacking"
    # the active host-header validator is gated until active testing is authorized
    gated = planner.plan_one(finding("Host header injection via Host"), allow_active=False)
    assert gated.method == "active" and gated.auto is False and gated.validator == "host-header-injection"
    allowed = planner.plan_one(finding("Host header injection via Host"), allow_active=True)
    assert allowed.method == "active" and allowed.auto is True


def test_full_registry_validates_all_four_classes_when_authorized():
    """End-to-end through the shared engine with every validator loaded (both editions use
    ALL_WEB_VALIDATORS): each detected-but-unvalidated class flips to validated."""
    http = FakeHttp(get_fn=lambda u: R(headers={}),               # clickjacking: framable
                    headers_fn=lambda u, h: _cors_reflect(True)(u, h) if "Origin" in h else _hh_location(u, h),
                    raw_fn=_gql_schema)
    fs = [
        finding("CORS reflects arbitrary external origin with credentials", "API8:2023"),
        finding("Host header injection via Host"),
        finding("GraphQL introspection enabled", "API9:2023"),
        finding("Page is framable (no X-Frame-Options / frame-ancestors) — clickjacking"),
    ]
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], http, allow_active=True).validate(fs)
    assert all(f.status == FindingStatus.VALIDATED for f in fs)
    # safe classes stay SAFE; the host-header probe is recorded INTRUSIVE
    by_title = {f.title: f for f in fs}
    assert by_title["Host header injection via Host"].validation.method == ValidationMethod.INTRUSIVE
    assert by_title["GraphQL introspection enabled"].validation.method == ValidationMethod.SAFE
