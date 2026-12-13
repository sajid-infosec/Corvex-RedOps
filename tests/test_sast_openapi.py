"""Code analysis: spec-dispatched Python handlers, hard-coded signing keys, debug runs.

All three were missed in the live run against a public intentionally-vulnerable API:
its handlers are wired by an OpenAPI spec (operationId) rather than a route
decorator, its Flask signing key is a string literal, and it calls ``.run(debug=True)``
on an app object named something other than ``app``.
"""
from __future__ import annotations

import json
import warnings

import pytest

corvex_sast = pytest.importorskip("corvex_sast")
from corvex_sast.scanner import ScanConfig, scan  # noqa: E402
from corvex_sast.analysis.openapi import find_operations, operation_for  # noqa: E402


def _write(root, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _found(root, kind=None):
    res = scan(str(root), ScanConfig())
    out = sorted((f.rule_id.rsplit(".", 1)[-1], f.file, f.line) for f in res.findings)
    return [f for f in out if kind is None or f[0] == kind]


HANDLER = '''import sqlite3
db = sqlite3.connect("x.db")

def get_by_username(username):
    return db.execute(f"SELECT * FROM users WHERE username = '{username}'").fetchall()

def get_by_id(user_id):
    return db.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()
'''

YAML_SPEC = '''openapi: 3.0.1
info: {title: users, version: "1"}
paths:
  /users/{username}:
    get:
      operationId: api_views.users.get_by_username
      parameters:
        - {name: username, in: path, required: true, schema: {type: string}}
      responses: {"200": {description: ok}}
  /users/id/{user_id}:
    get:
      operationId: api_views.users.get_by_id
      parameters:
        - {name: user_id, in: path, required: true, schema: {type: integer}}
      responses: {"200": {description: ok}}
'''


def test_operation_id_handler_parameters_are_remote_input(tmp_path):
    _write(tmp_path, {"api_views/__init__.py": "", "api_views/users.py": HANDLER,
                      "openapi_specs/openapi3.yml": YAML_SPEC})
    assert [f[1:] for f in _found(tmp_path, "sqli")] == [("api_views/users.py", 5)]


def test_typed_integer_parameter_stays_clean(tmp_path):
    """The spec says user_id is an integer: Connexion converts it before the call."""
    _write(tmp_path, {"api_views/__init__.py": "", "api_views/users.py": HANDLER,
                      "openapi_specs/openapi3.yml": YAML_SPEC})
    assert not [f for f in _found(tmp_path, "sqli") if f[2] == 8]


def test_without_a_spec_the_plain_function_is_not_a_source(tmp_path):
    _write(tmp_path, {"api_views/__init__.py": "", "api_views/users.py": HANDLER})
    assert _found(tmp_path, "sqli") == []


def test_router_controller_and_json_spec(tmp_path):
    spec = {"swagger": "2.0", "info": {"title": "t", "version": "1"},
            "paths": {"/search": {"post": {
                "operationId": "search",
                "x-swagger-router-controller": "app.handlers",
                "parameters": [{"name": "body", "in": "body", "schema": {"type": "object"}}]}}}}
    _write(tmp_path, {"app/__init__.py": "",
                      "app/handlers.py": "import os\n\ndef search(body):\n    os.system('grep ' + body['q'])\n",
                      "spec/api.json": json.dumps(spec)})
    assert [f[0] for f in _found(tmp_path)] == ["cmdi"]


def test_yaml_that_is_not_an_api_spec_is_ignored(tmp_path):
    _write(tmp_path, {"api_views/__init__.py": "", "api_views/users.py": HANDLER,
                      "ci/pipeline.yml": "steps:\n  - operationId: api_views.users.get_by_username\n"})
    assert _found(tmp_path, "sqli") == []


def test_operation_lookup_matches_on_the_module_suffix(tmp_path):
    _write(tmp_path, {"openapi.yaml": YAML_SPEC})
    ops = find_operations(str(tmp_path), [])
    assert operation_for(ops, "src.api_views.users", "get_by_username", None) == {"username": "string"}
    assert operation_for(ops, "other.users", "get_by_username", None) is None
    assert operation_for(ops, "api_views.users", "get_by_username", "SomeClass") is None


# ------------------------------------------------------------ signing keys
@pytest.mark.parametrize("line", [
    "app.config['SECRET_KEY'] = 'random'",
    'SECRET_KEY = "django-insecure-0123456789"',
    "app.secret_key = 'dev'",
    "app.config['JWT_SECRET_KEY'] = 'changeme'",
])
def test_hard_coded_signing_key(tmp_path, line):
    _write(tmp_path, {"config.py": f"from flask import Flask\napp = Flask(__name__)\n{line}\n"})
    assert _found(tmp_path, "hardcodedkey") == [("hardcodedkey", "config.py", 3)]


@pytest.mark.parametrize("line", [
    "app.config['SECRET_KEY'] = os.environ['SECRET_KEY']",
    "SECRET_KEY = os.getenv('SECRET_KEY')",
    "app.secret_key = ''",
    "app.config['SESSION_COOKIE_NAME'] = 'sid'",
    "SECRET_KEY_FILE = '/run/secrets/key'",
])
def test_signing_key_from_the_environment_is_not_flagged(tmp_path, line):
    _write(tmp_path, {"config.py": f"import os\nfrom flask import Flask\napp = Flask(__name__)\n{line}\n"})
    assert _found(tmp_path, "hardcodedkey") == []


# ------------------------------------------------------------------ debug
def test_debug_run_on_a_connexion_app_with_any_name(tmp_path):
    _write(tmp_path, {"app.py": "import connexion\nvuln_app = connexion.App(__name__)\n"
                                "vuln_app.run(host='0.0.0.0', port=5000, debug=True)\n"})
    assert _found(tmp_path, "debug") == [("debug", "app.py", 3)]


def test_run_on_something_that_is_not_an_app_is_not_debug(tmp_path):
    _write(tmp_path, {"jobs.py": "class Runner:\n    def run(self, debug=False):\n        pass\n"
                                 "worker = Runner()\nworker.run(debug=True)\n"})
    assert _found(tmp_path, "debug") == []


# --------------------------------------------------------------- warnings
def test_warnings_about_scanned_code_are_not_printed(tmp_path):
    _write(tmp_path, {"m.py": "import re\nPAT = re.compile('\\d+')\nif x is 1:\n    pass\n"})
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        scan(str(tmp_path), ScanConfig())
    assert not [w for w in caught if issubclass(w.category, SyntaxWarning)]


def test_signing_key_rule_is_in_the_rule_catalog():
    from corvex_sast.rules import rule_catalog
    rule = next(r for r in rule_catalog() if r["id"] == "corvex.python.hardcodedkey")
    assert rule["cwe"] == 321 and rule["severity"] == "high" and rule["remediation"]
