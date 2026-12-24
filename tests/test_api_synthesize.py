"""P2-8 API request synthesis: spec -> concrete example values, bodies, operations.

Pure/offline. Also an integration check that a synthesized body survives
build_api_metadata and reaches the fuzzer as JSON insertion points.
"""
from __future__ import annotations

import json

from pentestiq.api.synthesize import (
    example_for_schema, request_body_schema, synthesize_body, synthesize_operations,
    privileged_field_candidates, exposed_privileged_fields,
)
from pentestiq.api.api_ingest import build_api_metadata


# ---- example_for_schema: scalars & formats -------------------------------

def test_scalar_types():
    assert example_for_schema({}, {"type": "integer"}) == 1
    assert example_for_schema({}, {"type": "boolean"}) is True
    assert isinstance(example_for_schema({}, {"type": "string"}), str)


def test_string_formats():
    assert example_for_schema({}, {"type": "string", "format": "email"}) == "test@example.com"
    assert example_for_schema({}, {"type": "string", "format": "uuid"}).count("-") == 4
    assert example_for_schema({}, {"type": "string", "format": "date"}) == "2024-01-01"


def test_example_default_enum_win_over_type():
    assert example_for_schema({}, {"type": "string", "example": "fixed"}) == "fixed"
    assert example_for_schema({}, {"type": "integer", "default": 7}) == 7
    assert example_for_schema({}, {"type": "string", "enum": ["a", "b"]}) == "a"


def test_object_includes_required():
    schema = {"type": "object",
              "required": ["name", "age"],
              "properties": {"name": {"type": "string"},
                             "age": {"type": "integer"},
                             "nickname": {"type": "string"}}}
    out = example_for_schema({}, schema)
    assert out["name"] and out["age"] == 1
    assert "nickname" in out  # a few optionals included too


def test_array_of_objects():
    schema = {"type": "array", "items": {"type": "object",
              "properties": {"id": {"type": "integer"}}}}
    out = example_for_schema({}, schema)
    assert isinstance(out, list) and out and out[0]["id"] == 1


def test_allof_merges():
    schema = {"allOf": [
        {"type": "object", "properties": {"a": {"type": "integer"}}},
        {"type": "object", "properties": {"b": {"type": "boolean"}}},
    ]}
    out = example_for_schema({}, schema)
    assert out == {"a": 1, "b": True}


def test_ref_resolution():
    spec = {"components": {"schemas": {
        "User": {"type": "object", "required": ["id"],
                 "properties": {"id": {"type": "integer"}}}}}}
    out = example_for_schema(spec, {"$ref": "#/components/schemas/User"})
    assert out == {"id": 1}


def test_ref_cycle_is_bounded():
    spec = {"components": {"schemas": {
        "Node": {"type": "object", "properties": {
            "child": {"$ref": "#/components/schemas/Node"}, "v": {"type": "integer"}}}}}}
    out = example_for_schema(spec, {"$ref": "#/components/schemas/Node"})
    # must terminate and still produce a dict (cycle guard + depth cap)
    assert isinstance(out, dict) and out.get("v") == 1


# ---- request body schema (OpenAPI 3 + Swagger 2) -------------------------

def test_request_body_openapi3():
    op = {"requestBody": {"content": {"application/json": {
        "schema": {"type": "object", "properties": {"x": {"type": "integer"}}}}}}}
    sch = request_body_schema({}, op)
    assert sch and sch["properties"]["x"]["type"] == "integer"


def test_request_body_swagger2_in_body():
    op = {"parameters": [{"in": "body", "name": "payload",
                          "schema": {"type": "object", "properties": {"y": {"type": "string"}}}}]}
    sch = request_body_schema({}, op)
    assert sch and "y" in sch["properties"]


def test_no_body_returns_none():
    assert synthesize_body({}, {"parameters": [{"in": "query", "name": "q"}]}) is None
    assert synthesize_body({}, {}) is None


# ---- synthesize_operations ----------------------------------------------

SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com"}],
    "paths": {
        "/users/{id}": {
            "get": {"parameters": [{"in": "path", "name": "id", "schema": {"type": "integer"}}]},
            "put": {"requestBody": {"content": {"application/json": {
                "schema": {"type": "object", "required": ["name"],
                           "properties": {"name": {"type": "string"}}}}}}},
        },
        "/orders": {
            "post": {"requestBody": {"content": {"application/json": {
                "schema": {"type": "object", "properties": {"total": {"type": "number"}}}}}}},
        },
    },
}


def test_operations_listed_with_concrete_path():
    ops, _ = synthesize_operations(SPEC)
    by = {(o["method"], o["path"]): o for o in ops}
    assert ("GET", "/users/{id}") in by and ("PUT", "/users/{id}") in by
    assert ("POST", "/orders") in by
    # path param filled -> no braces left
    assert "{" not in by[("GET", "/users/{id}")]["concrete_path"]
    assert by[("GET", "/users/{id}")]["has_body"] is False
    assert by[("PUT", "/users/{id}")]["has_body"] is True


def test_json_bodies_keyed_by_path_prefer_body_verbs():
    _, bodies = synthesize_operations(SPEC)
    assert "/orders" in bodies and bodies["/orders"]["total"] == 1.0
    # /users/{id} has GET (no body) + PUT (body) -> the PUT body wins
    assert "/users/{id}" in bodies and bodies["/users/{id}"]["name"]


# ---- integration: metadata -> fuzzer insertion points --------------------

def test_metadata_emits_operations_and_bodies():
    meta = build_api_metadata(json.dumps(SPEC))
    assert meta.get("operations")
    assert meta.get("json_bodies", {}).get("/orders", {}).get("total") == 1.0


def test_synthesized_body_reaches_fuzzer_as_json_points():
    from pentestiq.fuzzing.points import build_points

    meta = build_api_metadata(json.dumps(SPEC))

    class _Ctx:
        base_url = "https://api.example.com"
        primary = None
        extra = meta
    pts = build_points(_Ctx(), max_points=40)
    json_pts = [p for p in pts if p.location == "json"]
    # the synthesized /orders body produced a JSON leaf injection point
    assert any(p.param == "total" for p in json_pts)
    # and it carries the full body template so the fuzzer sends valid JSON
    tgt = next(p for p in json_pts if p.param == "total")
    assert isinstance(tgt.body_template, dict) and "total" in tgt.body_template


# ---- mass assignment / privileged field derivation (API6) ----------------

def test_privileged_candidates_skip_present_fields():
    body = {"name": "x", "role": "user"}
    cand = privileged_field_candidates(body)
    assert "role" not in cand            # already present -> not re-probed
    assert cand.get("is_admin") is True  # privilege probe added
    assert cand.get("balance") == "test" or isinstance(cand.get("balance"), (int, str))
    assert "name" not in cand            # ordinary field never probed


def test_privileged_values_are_plausible():
    cand = privileged_field_candidates({})
    assert cand["role"] == "admin"
    assert cand["is_verified"] is True
    assert cand["owner_id"] == 1


def test_exposed_privileged_fields_flags_only_sensitive():
    assert set(exposed_privileged_fields({"name": "x", "is_admin": True, "balance": 5})) == {
        "is_admin", "balance"}
    assert exposed_privileged_fields({"name": "x", "title": "y"}) == []


def test_graceful_on_empty_and_garbage_spec():
    assert synthesize_operations({}) == ([], {})
    meta = build_api_metadata("not a spec {{{")
    assert "operations" not in meta or meta["operations"] == []
