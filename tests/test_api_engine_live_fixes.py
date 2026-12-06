"""API engine fixes from the live run against the VAmPI training API on Sajid's PC (6 Dec 2026).

- The asset was the spec's address, so the template engine and the native checks sent every request
  under ``/openapi.json/…`` and never reached the API.
- The spec's operations never reached the native checks (object access, privileged functions).
- A GET whose name says it changes data (VAmPI's ``GET /createdb`` resets its database) must never be
  called by a check, even though GET is meant to be read-only.
- A spec that says an operation returns secrets without sign-in is now confirmed by reading it.
- A tool that hit its time limit lost everything it had already printed."""
from __future__ import annotations

import json
import logging
import subprocess

import pytest

from pentestiq.checks.base import HttpClient, Response
from pentestiq.config import AppConfig
from pentestiq.core.module_base import ModuleContext
from pentestiq.integrations.base import ToolIntegration
from pentestiq.integrations.nuclei_tool import NucleiIntegration
from pentestiq.integrations.openapi_tool import OpenApiIntegration, spec_base_url
from pentestiq.models import Asset, AssetType, Engagement, Finding, FindingStatus, Severity

LOG = logging.getLogger("t")
SPEC_URL = "http://lab-api.example:5000/openapi.json"


def _spec(**extra):
    user = {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}
    listing = {"200": {"content": {"application/json": {"schema": {"type": "array", "items": user}}}}}
    return {"openapi": "3.0.0", "servers": [{"url": "http://localhost:5000"}],
            "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
            "paths": {
                "/createdb": {"get": {}},
                "/users/v1": {"get": {}},
                "/users/v1/_debug": {"get": {"responses": listing}},
                "/users/v1/{username}": {"get": {}},
                "/orders/{order_id}": {"get": {"security": [{"b": []}]}},
                "/admin/reset": {"get": {}},
                "/users/v1/register": {"post": {}},
            }, **extra}


@pytest.mark.parametrize("spec, ident, base", [
    ({"servers": [{"url": "http://localhost:5000"}]}, SPEC_URL, "http://lab-api.example:5000"),
    ({"servers": [{"url": "/api/v3"}]}, "https://shop.example/api/v3/openapi.json", "https://shop.example/api/v3"),
    ({"servers": [{"url": "{scheme}://{host}/v1"}]}, "https://shop.example/openapi.json", "https://shop.example"),
    ({"swagger": "2.0", "host": "api.shop.example", "basePath": "/v2", "schemes": ["https"]},
     "/uploads/spec.json", "https://api.shop.example/v2"),
    ({"servers": [{"url": "https://api.shop.example/v1/"}]}, "/uploads/spec.yaml", "https://api.shop.example/v1"),
    ({"servers": [{"url": "/v1"}]}, "/uploads/spec.yaml", ""),
])
def test_the_api_answers_where_the_spec_says_on_the_host_that_served_it(spec, ident, base):
    assert spec_base_url(spec, ident) == base


def test_the_spec_hands_its_read_operations_to_the_checks():
    a = Asset(type=AssetType.API, identifier=SPEC_URL)
    OpenApiIntegration().parse(json.dumps(_spec()), a)
    m = a.metadata
    assert m["base_url"] == "http://lab-api.example:5000"
    assert m["discovered_urls"] == ["http://lab-api.example:5000/users/v1",
                                    "http://lab-api.example:5000/users/v1/_debug"]
    assert m["privileged_endpoints"] == ["http://lab-api.example:5000/users/v1/_debug"]
    assert m["idor_endpoints"] == ["http://lab-api.example:5000/orders/{id}"]       # {username} isn't an id
    # every single-key object endpoint is checked across signed-in users
    assert m["object_endpoints"] == ["http://lab-api.example:5000/users/v1/{id}",
                                     "http://lab-api.example:5000/orders/{id}"]
    assert m["api_secret_reads"] == ["http://lab-api.example:5000/users/v1/_debug"]
    # never a GET whose name says it changes something
    assert not any("createdb" in u or "reset" in u for v in m.values() if isinstance(v, list) for u in v)


def test_settings_made_by_hand_are_kept():
    a = Asset(type=AssetType.API, identifier=SPEC_URL,
              metadata={"base_url": "http://lab-api.example:5000/v9", "discovered_urls": ["http://x.example/a"]})
    OpenApiIntegration().parse(json.dumps(_spec()), a)
    assert a.metadata["base_url"] == "http://lab-api.example:5000/v9"
    assert a.metadata["discovered_urls"][0] == "http://x.example/a"


def test_the_template_engine_targets_the_api_not_its_spec(monkeypatch):
    seen = {}
    monkeypatch.setattr("pentestiq.integrations.base.run_command",
                        lambda cmd, timeout=0, **k: seen.setdefault("cmd", cmd) and "")
    a = Asset(type=AssetType.API, identifier=SPEC_URL, metadata={"base_url": "http://lab-api.example:5000"})
    NucleiIntegration().run(a, None)
    assert seen["cmd"][seen["cmd"].index("-u") + 1] == "http://lab-api.example:5000"
    NucleiIntegration().run(Asset(type=AssetType.WEB, identifier="https://shop.example"), None)


class _Http(HttpClient):
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def request(self, method, url, headers=None, data=None):
        self.calls.append((method, url, dict(headers or {})))
        status, body = self.answers.get(url, (404, ""))
        return Response(status=status, headers={}, text=body, elapsed_ms=1.0, url=url)


def _module_run(answers):
    from pentestiq.modules.api import ApiModule
    a = Asset(type=AssetType.API, identifier=SPEC_URL)
    findings = OpenApiIntegration().parse(json.dumps(_spec()), a)
    eng = Engagement(name="t")
    ctx = ModuleContext(engagement=eng, asset=a, config=AppConfig(), logger=LOG,
                        extra={"checks_http_client": _Http(answers)})
    http = ctx.extra["checks_http_client"]
    ApiModule._confirm_secret_reads(ApiModule._context(ctx), findings)
    return {f.location: f for f in findings}, http


def test_secrets_returned_without_sign_in_are_confirmed_by_reading_them():
    body = json.dumps({"users": [{"username": "name1", "password": "pass1"},
                                 {"username": "admin", "password": "pass1"}]})
    fs, http = _module_run({"http://lab-api.example:5000/users/v1/_debug": (200, body)})
    f = fs["GET /users/v1/_debug"]
    assert f.severity == Severity.HIGH and f.status == FindingStatus.VALIDATED
    assert f.evidence[-1].description.startswith("GET without credentials returned 2 password values")
    assert "pass1" not in json.dumps([e.model_dump() for e in f.evidence])            # values never kept
    assert http.calls == [("GET", "http://lab-api.example:5000/users/v1/_debug", {})]


@pytest.mark.parametrize("answer", [(401, '{"error": "sign in"}'), (200, '{"users": [{"password": ""}]}'),
                                    (200, "<html>not json</html>")])
def test_nothing_is_confirmed_without_secret_values(answer):
    fs, _ = _module_run({"http://lab-api.example:5000/users/v1/_debug": answer})
    assert fs["GET /users/v1/_debug"].status == FindingStatus.DETECTED


class _Slow(ToolIntegration):
    tool_name = "Nuclei"
    engine_key = "nuclei"

    def is_available(self):
        return True

    def run(self, asset, ctx=None):
        line = json.dumps({"template-id": "t1", "info": {"name": "Found before the limit", "severity": "high"}})
        raise subprocess.TimeoutExpired("nuclei", 600, output=(line + "\n{\"templ").encode())

    def parse(self, raw, asset):
        return NucleiIntegration().parse(raw, asset)


def test_a_timed_out_tool_keeps_what_it_found_before_the_limit():
    eng = Engagement(name="t")
    a = Asset(type=AssetType.WEB, identifier="https://shop.example")
    ctx = ModuleContext(engagement=eng, asset=a, config=AppConfig(), logger=LOG)
    found = _Slow().scan(a, ctx)
    assert [f.title for f in found] == ["Found before the limit"]
    (note,) = eng.run_notes
    assert "timed out" in note and "only the 1 result(s) found before then are included" in note
    assert "nuclei" not in note.lower()
