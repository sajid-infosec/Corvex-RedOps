"""P2-8c: API9 shadow-endpoint baseline wiring + API4 resource-consumption check."""
from __future__ import annotations

import json

from pentestiq.models import Asset, AssetType
from pentestiq.checks.base import HttpClient, Response, CheckContext
from pentestiq.checks.inventory_checks import (
    ResourceConsumptionCheck, ShadowEndpointCheck, _count_items, _unbounded,
)
from pentestiq.api.api_ingest import build_api_metadata


class FakeHttp(HttpClient):
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, headers=None, data=None):
        self.calls.append((method, url))
        return self.handler(method, url, headers or {}, data)


def _resp(status=200, text="", url="http://target/"):
    return Response(status=status, headers={}, text=text, elapsed_ms=1.0, url=url)


def _ctx(http, meta=None, allow_active=False):
    return CheckContext(asset=Asset(type=AssetType.API, identifier="http://target", metadata=meta or {}),
                        base_url="http://target", http=http, identities=[], allow_active=allow_active)


SPEC = json.dumps({
    "openapi": "3.0.0", "servers": [{"url": "http://target"}],
    "paths": {
        "/items": {"get": {"parameters": [{"in": "query", "name": "limit", "schema": {"type": "integer"}}]}},
        "/users/{id}": {"get": {"parameters": [{"in": "path", "name": "id", "schema": {"type": "integer"}}]}},
    },
})


# ---- documented_paths wiring (API9 baseline) -----------------------------

def test_build_metadata_emits_documented_paths():
    meta = build_api_metadata(SPEC)
    assert "/items" in meta["documented_paths"]
    assert "/users/{id}" in meta["documented_paths"]


def test_postman_metadata_also_emits_documented_paths():
    coll = json.dumps({"info": {"schema": "getpostman.com/collection/v2.1.0"},
                       "item": [{"name": "a", "request": {"method": "GET",
                                 "url": {"raw": "http://target/orders", "path": ["orders"]}}}]})
    meta = build_api_metadata(coll)
    assert "/orders" in meta["documented_paths"]


def test_shadow_check_has_baseline_and_flags_undocumented():
    meta = build_api_metadata(SPEC)
    meta["discovered_paths"] = ["/items", "/debug"]      # /debug is undocumented

    def handler(method, url, headers, data):
        # soft-404 probe (random path) -> 404; /debug -> 200; others -> 404
        return _resp(200, "ok", url) if url.rstrip("/").endswith("/debug") else _resp(404, "nope", url)
    chk = ShadowEndpointCheck()
    ctx = _ctx(FakeHttp(handler), meta)
    assert chk.applicable(ctx)                            # both documented + discovered present
    findings = chk.run(ctx)
    assert any("/debug" in (f.location or "") for f in findings)
    assert not any("/items" in (f.location or "") for f in findings)   # documented -> not flagged


# ---- pure helpers --------------------------------------------------------

def test_count_items():
    assert _count_items(_resp(text=json.dumps([1, 2, 3]))) == 3
    assert _count_items(_resp(text=json.dumps({"data": [1, 2]}))) == 2
    assert _count_items(_resp(text=json.dumps({"results": list(range(7))}))) == 7
    assert _count_items(_resp(text="not json")) == 0
    assert _count_items(_resp(text=json.dumps({"total": 5}))) == 0   # scalar envelope


def test_unbounded():
    assert _unbounded(10, 500) is True
    assert _unbounded(10, 10) is False       # capped
    assert _unbounded(10, 50) is False       # grew but not large
    assert _unbounded(0, 0) is False


# ---- ResourceConsumptionCheck (API4), gated active -----------------------

def _paging_meta():
    return {"params": {"/items": ["limit"]}}


def test_api4_not_applicable_without_allow_active():
    chk = ResourceConsumptionCheck()
    ctx = _ctx(FakeHttp(lambda *a: _resp()), _paging_meta(), allow_active=False)
    assert chk.applicable(ctx) is False


def test_api4_not_applicable_without_paging_param():
    chk = ResourceConsumptionCheck()
    ctx = _ctx(FakeHttp(lambda *a: _resp()), {"params": {"/x": ["q"]}}, allow_active=True)
    assert chk.applicable(ctx) is False


def test_api4_flags_unbounded_response():
    def handler(method, url, headers, data):
        n = 500 if "100000" in url else 10         # server honors the absurd limit -> no cap
        return _resp(200, json.dumps([{"i": i} for i in range(n)]), url)
    chk = ResourceConsumptionCheck()
    ctx = _ctx(FakeHttp(handler), _paging_meta(), allow_active=True)
    assert chk.applicable(ctx)
    findings = chk.run(ctx)
    assert len(findings) == 1 and findings[0].category == "API4:2023"
    assert "/items" in findings[0].location


def test_api4_no_finding_when_capped():
    def handler(method, url, headers, data):
        return _resp(200, json.dumps([{"i": i} for i in range(10)]), url)   # always capped at 10
    chk = ResourceConsumptionCheck()
    findings = chk.run(_ctx(FakeHttp(handler), _paging_meta(), allow_active=True))
    assert findings == []


def test_api4_graceful_on_error():
    def handler(method, url, headers, data):
        raise OSError("boom")
    chk = ResourceConsumptionCheck()
    assert chk.run(_ctx(FakeHttp(handler), _paging_meta(), allow_active=True)) == []
