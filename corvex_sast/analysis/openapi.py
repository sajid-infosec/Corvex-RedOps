"""Handlers that a framework dispatches to by name from an OpenAPI / Swagger spec.

Connexion (and similar spec-first frameworks) route a request to the function
named by an operation's ``operationId`` — no route decorator marks the handler in
the code. Without the spec those handlers look like plain functions and their
parameters are not request input; this reads the spec so they are.

Returns {handler path: {parameter name: declared type}}. The handler path is the
operationId, prefixed by ``x-openapi-router-controller`` when one is set (then the
operationId is the bare function name). A request body reaches the handler as
``body``. Declared types let integer / number / boolean parameters stay clean.
"""
from __future__ import annotations

import json
import os
import re

SPEC_EXT = (".yaml", ".yml", ".json")
MAX_SPEC_BYTES = 2_000_000
MAX_SPECS = 50
_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_CONTROLLER = ("x-openapi-router-controller", "x-swagger-router-controller")
_OPID_RX = re.compile(r"""["']?operationId["']?\s*:\s*["']?([A-Za-z_][\w.]*)""")


def find_operations(root: str, exclude_dirs=frozenset()) -> dict[str, dict[str, str]]:
    if not root or not os.path.isdir(root):
        return {}
    ops: dict[str, dict[str, str]] = {}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs and not d.startswith("."))
        for fn in sorted(filenames):
            if not fn.lower().endswith(SPEC_EXT):
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_SPEC_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if "operationId" not in text or not re.search(r"\b(?:openapi|swagger)\b", text):
                continue
            seen += 1
            for handler, params in _operations(text).items():
                ops.setdefault(handler, {}).update(params)
            if seen >= MAX_SPECS:
                return ops
    return ops


def _load(text: str):
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        import yaml
        return yaml.safe_load(text)
    except Exception:                                   # no PyYAML, or not valid YAML
        return None


def _operations(text: str) -> dict[str, dict[str, str]]:
    doc = _load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        # unreadable spec: the operation ids alone still mark the handlers
        return {m.group(1): {} for m in _OPID_RX.finditer(text)}
    out: dict[str, dict[str, str]] = {}
    for item in doc["paths"].values():
        if not isinstance(item, dict):
            continue
        path_ctrl = _controller(item)
        path_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in _METHODS:
            op = item.get(method)
            if not isinstance(op, dict) or not isinstance(op.get("operationId"), str):
                continue
            opid = op["operationId"].strip()
            ctrl = _controller(op) or path_ctrl
            handler = f"{ctrl}.{opid}" if ctrl else opid
            params: dict[str, str] = {}
            for p in path_params + (op.get("parameters") if isinstance(op.get("parameters"), list) else []):
                if not isinstance(p, dict) or not isinstance(p.get("name"), str):
                    continue
                if p.get("in") == "body":                # Swagger 2 body parameter
                    params[op.get("x-body-name") or "body"] = "object"
                    continue
                schema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
                params[p["name"]] = str(schema.get("type") or p.get("type") or "string")
            if isinstance(op.get("requestBody"), dict):  # OpenAPI 3 body
                params[op.get("x-body-name") or "body"] = "object"
            out[handler] = params
    return out


def _controller(node: dict) -> str:
    for k in _CONTROLLER:
        v = node.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def operation_for(ops: dict, module: str, func: str, cls: str | None = None):
    """The spec operation a function implements, or None. The module path may carry
    an extra leading folder (an archive's top directory), so match on the suffix."""
    if not ops:
        return None
    c = f"{module}.{cls}.{func}" if cls else f"{module}.{func}"   # a method answers only to Class.method
    for handler, params in ops.items():
        if c == handler or c.endswith("." + handler):
            return params
    return None
