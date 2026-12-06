from pathlib import Path
from pentestiq.integrations.openapi_tool import OpenApiIntegration
from pentestiq.models import Asset, AssetType, Severity

FIX = Path(__file__).parent / "fixtures"


def _api():
    return Asset(type=AssetType.API, identifier="http://api.example.com/openapi.json")


def test_openapi_enumerates_and_flags_auth():
    raw = (FIX / "openapi_sample.json").read_text(encoding="utf-8")
    findings = OpenApiIntegration().parse(raw, _api())
    endpoints = [f for f in findings if f.category == "api-endpoint"]
    assert len(endpoints) == 2                      # /users and /health
    unauth = [f for f in findings if f.category == "api-auth"]
    # POST /users (no security) changes data without authentication; GET /health is public by design
    # (not reported since 6 Dec 2026); GET /users has bearer security so it is NOT flagged
    titles = " ".join(f.title for f in unauth)
    assert "Unauthenticated API operation changes data: POST /users" in titles
    assert "/health" not in titles
    assert "GET /users" not in titles
    assert all(f.severity == Severity.MEDIUM for f in unauth)


def test_openapi_flags_missing_scheme():
    # a spec with no securitySchemes -> MEDIUM finding
    raw = '{"openapi":"3.0.0","paths":{"/x":{"get":{}}}}'
    findings = OpenApiIntegration().parse(raw, _api())
    assert any(f.category == "api-auth" and f.severity == Severity.MEDIUM
               and "no authentication scheme" in f.title for f in findings)


def test_openapi_is_available():
    assert OpenApiIntegration().is_available() is True


def _spec(paths, components=None, servers=None):
    import json
    return json.dumps({"openapi": "3.0.0", "servers": servers or [],
                       "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}},
                                      **(components or {})}, "paths": paths})


def test_operations_are_ranked_by_what_they_expose():
    # modelled on a deliberately vulnerable training API's spec
    user = {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}
    ok = {"200": {"content": {"application/json": {"schema": {"type": "array",
                                                              "items": {"$ref": "#/components/schemas/User"}}}}}}
    raw = _spec({
        "/": {"get": {}},
        "/users/v1/login": {"post": {}},
        "/users/v1/register": {"post": {}},
        "/healthz": {"get": {}},
        "/createdb": {"get": {}},
        "/users/v1/_debug": {"get": {"responses": ok}},
        "/users/v1": {"get": {}},
        "/books/v1": {"get": {}},
        "/me": {"get": {"security": [{"b": []}], "responses": ok}},
    }, components={"schemas": {"User": user}}, servers=[{"url": "http://api.bank.example"},
                                                       {"url": "http://localhost:5000"}])
    fs = {f.location: f for f in OpenApiIntegration().parse(raw, _api()) if f.category != "api-endpoint"}
    assert fs["GET /users/v1/_debug"].severity == Severity.HIGH
    assert "password" in fs["GET /users/v1/_debug"].evidence[0].description
    assert fs["GET /createdb"].title.startswith("Debug or internal API operation")
    assert fs["GET /users/v1"].title.startswith("Unauthenticated API access to user records")
    assert fs["GET /books/v1"].severity == Severity.LOW
    assert fs["GET /me"].title.startswith("API response includes secret fields")       # authenticated: medium
    assert fs["GET /me"].severity == Severity.MEDIUM
    for public in ("GET /", "POST /users/v1/login", "POST /users/v1/register", "GET /healthz"):
        assert public not in fs
    assert fs["http://api.bank.example"].category == "api-transport"
    assert "http://localhost:5000" not in fs


def test_a_reference_loop_in_the_spec_is_harmless():
    loop = {"Node": {"type": "object", "properties": {"next": {"$ref": "#/components/schemas/Node"}}}}
    raw = _spec({"/nodes": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {
        "$ref": "#/components/schemas/Node"}}}}}}}}, components={"schemas": loop})
    fs = OpenApiIntegration().parse(raw, _api())
    assert [f.severity for f in fs if f.category == "api-auth"] == [Severity.LOW]
