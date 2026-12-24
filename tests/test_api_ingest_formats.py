"""P2-8b API ingest breadth: Postman collection + GraphQL SDL -> same metadata shape.

Pure/offline. Also confirms the OpenAPI path (and shared identity handling) is
unchanged, and that a Postman JSON body reaches the fuzzer as JSON points.
"""
from __future__ import annotations

import json

from pentestiq.api.ingest_formats import (
    detect_format, postman_metadata, graphql_metadata,
)
from pentestiq.api.api_ingest import build_api_metadata


POSTMAN = {
    "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [
        {"name": "users folder", "item": [
            {"name": "list", "request": {"method": "GET",
                "url": {"raw": "https://api.example.com/users?limit=10",
                        "host": ["api", "example", "com"], "path": ["users"],
                        "query": [{"key": "limit", "value": "10"}]}}},
            {"name": "get one", "request": {"method": "GET",
                "url": {"raw": "https://api.example.com/users/:id",
                        "path": ["users", ":id"]}}},
        ]},
        {"name": "create", "request": {"method": "POST",
            "url": {"raw": "https://api.example.com/orders", "path": ["orders"]},
            "body": {"mode": "raw", "raw": "{\"total\": 5, \"item\": \"x\"}"}}},
    ],
}

GRAPHQL_SDL = """
schema { query: Query, mutation: Mutation }
type Query {
  user(id: ID): User
  orders(limit: Int): [Order]
}
type Mutation {
  createOrder(total: Float, note: String): Order
}
type User { id: ID name: String }
type Order { id: ID total: Float }
"""


# ---- detection -----------------------------------------------------------

def test_detect_format():
    assert detect_format(json.dumps(POSTMAN), POSTMAN) == "postman"
    assert detect_format(GRAPHQL_SDL, None) == "graphql"
    assert detect_format('{"openapi":"3.0.0","paths":{}}', {"openapi": "3.0.0", "paths": {}}) == "openapi"


# ---- Postman -------------------------------------------------------------

def test_postman_operations_and_bodies():
    meta = postman_metadata(POSTMAN)
    ops = {(o["method"], o["path"]) for o in meta["operations"]}
    assert ("GET", "/users") in ops
    assert ("GET", "/users/{id}") in ops          # :id normalised to {id}
    assert ("POST", "/orders") in ops
    # raw JSON body captured and keyed by path
    assert meta["json_bodies"]["/orders"] == {"total": 5, "item": "x"}
    # GET query param surfaced, GET data endpoint recorded, base url inferred
    assert "limit" in meta["params"]["/users"]
    assert "/users" in meta["data_endpoints"]
    assert meta["base_url"] == "https://api.example.com"


def test_postman_graphql_body_mode():
    coll = {"info": {"schema": "getpostman.com/collection/v2.1.0"}, "item": [
        {"name": "gql", "request": {"method": "POST",
            "url": {"raw": "https://api.example.com/graphql", "path": ["graphql"]},
            "body": {"mode": "graphql", "graphql": {"query": "query { me }", "variables": "{}"}}}}]}
    meta = postman_metadata(coll)
    assert meta["json_bodies"]["/graphql"]["query"] == "query { me }"


# ---- GraphQL SDL ---------------------------------------------------------

def test_graphql_operations_per_field():
    meta = graphql_metadata(GRAPHQL_SDL)
    tags = {o.get("graphql") for o in meta["operations"]}
    assert "query.user" in tags and "query.orders" in tags and "mutation.createOrder" in tags
    assert all(o["path"] == "/graphql" for o in meta["operations"])


def test_graphql_synthesizes_query_document():
    meta = graphql_metadata(GRAPHQL_SDL)
    q = meta["json_bodies"]["/graphql"]["query"]
    assert q.startswith("query {") and "(" in q  # an arg was synthesized for user(id:) or orders(limit:)
    # a mutation body is kept separately so it is also fuzzable
    assert any(k.startswith("/graphql#mutation") for k in meta["json_bodies"])


# ---- integration through build_api_metadata ------------------------------

def test_build_metadata_routes_postman():
    meta = build_api_metadata(json.dumps(POSTMAN), base_url="https://api.example.com",
                              bearer_token="abc", object_ids_a=["1"])
    assert meta.get("operations") and meta["json_bodies"]["/orders"]["total"] == 5
    assert meta["identities"][0]["token"] == "abc"       # shared identity handling works
    assert meta["jwt"] == "abc"


def test_build_metadata_routes_graphql():
    meta = build_api_metadata(GRAPHQL_SDL, base_url="https://api.example.com")
    assert meta.get("operations") and meta["base_url"] == "https://api.example.com"
    assert "/graphql" in meta["json_bodies"]


def test_postman_body_reaches_fuzzer():
    from pentestiq.fuzzing.points import build_points
    meta = build_api_metadata(json.dumps(POSTMAN))

    class _Ctx:
        base_url = "https://api.example.com"
        primary = None
        extra = meta
    pts = build_points(_Ctx(), max_points=40)
    json_params = {p.param for p in pts if p.location == "json"}
    assert "total" in json_params


def test_openapi_path_unchanged_regression():
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://api.example.com"}],
            "paths": {"/users/{id}": {"get": {"parameters": [
                {"in": "path", "name": "id", "schema": {"type": "integer"}}]}}}}
    meta = build_api_metadata(json.dumps(spec), bearer_token="Bearer xyz", object_ids_a=["7"])
    # OpenAPI still produces idor/data endpoints and the shared identities
    assert meta["identities"][0]["token"] == "xyz"       # "Bearer " stripped
    assert meta["identities"][0]["object_ids"] == ["7"]
    assert "/users/{id}" in meta["idor_endpoints"]
    assert meta.get("operations")  # P2-8 synthesis still runs on the OpenAPI path


def test_graceful_on_garbage():
    meta = build_api_metadata("]]not valid[[")
    assert isinstance(meta, dict)  # never raises
