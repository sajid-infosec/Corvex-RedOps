"""API9 version-sprawl + API2 unauthenticated-endpoint passive checks, and the
ingest that feeds the latter. All passive — no network (the FakeHttp is unused)."""
from __future__ import annotations

import json

from pentestiq.models import Asset, AssetType
from pentestiq.checks.base import HttpClient, Response, CheckContext
from pentestiq.checks.inventory_checks import (
    VersionSprawlCheck, UnauthenticatedEndpointCheck, _versions_in,
)
from pentestiq.api.api_ingest import build_api_metadata


class FakeHttp(HttpClient):
    def request(self, method, url, headers=None, data=None):
        return Response(status=404, headers={}, text="", elapsed_ms=1.0, url=url)


def _ctx(meta):
    return CheckContext(asset=Asset(type=AssetType.API, identifier="http://target", metadata=meta or {}),
                        base_url="http://target", http=FakeHttp(), identities=[], allow_active=False)


# ---- version sprawl (API9:2023) -----------------------------------------

def test_version_sprawl_fires_on_two_versions():
    chk = VersionSprawlCheck()
    ctx = _ctx({"documented_paths": ["/api/v1/users", "/api/v2/users", "/api/v2/orders"]})
    assert chk.applicable(ctx)
    f = chk.run(ctx)
    assert len(f) == 1 and f[0].category == "API9:2023"
    assert "v1" in f[0].title and "v2" in f[0].title


def test_version_sprawl_date_versions():
    chk = VersionSprawlCheck()
    ctx = _ctx({"discovered_paths": ["/2023-01-01/x", "/2024-06-01/y"]})
    assert chk.applicable(ctx) and len(chk.run(ctx)) == 1


def test_version_sprawl_silent_single_version():
    chk = VersionSprawlCheck()
    ctx = _ctx({"documented_paths": ["/api/v1/users", "/api/v1/orders"]})
    assert not chk.applicable(ctx) and chk.run(ctx) == []


def test_version_sprawl_ignores_numeric_ids():
    # a bare numeric id segment must never be read as a version token
    assert _versions_in(["/users/1", "/users/2", "/orders/42"]) == {}
    assert not VersionSprawlCheck().applicable(_ctx({"documented_paths": ["/users/1", "/users/2"]}))


def test_version_sprawl_combines_documented_and_discovered():
    chk = VersionSprawlCheck()
    ctx = _ctx({"documented_paths": ["/v1/a"], "discovered_paths": ["/v2/b"]})
    assert chk.applicable(ctx) and len(chk.run(ctx)) == 1


# ---- unauthenticated endpoint (API2:2023) --------------------------------

def test_unauth_endpoint_fires():
    chk = UnauthenticatedEndpointCheck()
    ctx = _ctx({"unauthenticated_paths": ["/admin/secret", "/reports/export"]})
    assert chk.applicable(ctx)
    f = chk.run(ctx)
    assert {x.location for x in f} == {"/admin/secret", "/reports/export"}
    assert all(x.category == "API2:2023" for x in f)


def test_unauth_endpoint_excludes_public_by_design():
    chk = UnauthenticatedEndpointCheck()
    ctx = _ctx({"unauthenticated_paths": ["/login", "/health", "/.well-known/jwks.json", "/docs"]})
    assert not chk.applicable(ctx) and chk.run(ctx) == []


def test_unauth_endpoint_silent_without_metadata():
    assert not UnauthenticatedEndpointCheck().applicable(_ctx({}))


# ---- ingest: unauthenticated_paths ---------------------------------------

def _spec(paths, global_sec=None, schemes=True):
    s = {"openapi": "3.0.0", "servers": [{"url": "http://target"}], "paths": paths}
    if schemes:
        s["components"] = {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}
    if global_sec is not None:
        s["security"] = global_sec
    return json.dumps(s)


def test_ingest_flags_public_optout_in_authed_api():
    spec = _spec({
        "/admin": {"get": {}},                      # inherits the global requirement → authed
        "/promo": {"get": {"security": []}},        # explicit empty requirement → public opt-out
    }, global_sec=[{"bearer": []}])
    meta = build_api_metadata(spec)
    assert meta.get("unauthenticated_paths") == ["/promo"]


def test_ingest_no_flag_when_api_fully_public():
    spec = _spec({"/a": {"get": {"security": []}}, "/b": {"get": {"security": []}}},
                 global_sec=[])
    meta = build_api_metadata(spec)
    assert "unauthenticated_paths" not in meta        # nothing requires auth → nothing stands out


def test_ingest_no_flag_without_schemes():
    spec = _spec({"/a": {"get": {}}, "/promo": {"get": {"security": []}}},
                 global_sec=[{"bearer": []}], schemes=False)
    meta = build_api_metadata(spec)
    assert "unauthenticated_paths" not in meta
