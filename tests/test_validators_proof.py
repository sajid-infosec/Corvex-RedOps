"""G-A: proof-of-exploit validators.

Each new validator confirms one injection class with a safe (or gated-active),
non-destructive probe, flipping detected -> validated with evidence, or dismissing a
false positive. The active command-injection timing validator runs only under
allow_active and is recorded as INTRUSIVE. Coverage is surfaced by the planner.
"""
from __future__ import annotations

import pytest

from pentestiq.models import Asset, AssetType, Finding
from pentestiq.models.enums import FindingStatus, ValidationMethod, ValidationResult
from pentestiq.validators import (
    ValidationEngine, ValidationPlanner, ALL_WEB_VALIDATORS,
    PathTraversalValidator, SstiValidator, NoSqliValidator, CrlfValidator,
    CmdInjectionTimeValidator,
)
from pentestiq.validators.base import HttpClient, HttpResponse

ASSET = Asset(type=AssetType.WEB, identifier="http://127.0.0.1:8181/")


def finding(title, category, param="q", url="http://127.0.0.1:8181/p"):
    loc = f"GET {url}?{param}=1 [{param}]"
    return Finding(asset=ASSET, title=title, category=category, location=loc,
                   source_tools=["fuzzing"], rule_id="d")


class Mock(HttpClient):
    """Returns a response computed from the value sent in the tested parameter."""
    def __init__(self, fn):
        self.fn = fn
        self.calls = []

    def get(self, url, params=None):
        val = (params or {}).get("q", "")
        self.calls.append(val)
        status, text, headers, elapsed = self.fn(val)
        return HttpResponse(status=status, text=text, elapsed_ms=elapsed, url=url, headers=headers or {})

    def post(self, url, data=None):
        return self.get(url, data)


# ---------------------------------------------------------------- path traversal
def test_path_traversal_confirmed_and_dismissed():
    passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    vuln = Mock(lambda v: (200, passwd, {}, 5) if "etc/passwd" in v or "win.ini" in v else (200, "home", {}, 5))
    out = PathTraversalValidator().validate(finding("Path traversal / LFI", "CWE-22"), vuln)
    assert out.result == ValidationResult.CONFIRMED and "passwd" in out.evidence_desc.lower()

    safe = Mock(lambda v: (404, "not found", {}, 5))
    out = PathTraversalValidator().validate(finding("Path traversal / LFI", "CWE-22"), safe)
    assert out.result == ValidationResult.NOT_EXPLOITABLE


# ---------------------------------------------------------------- SSTI
def test_ssti_evaluated_vs_reflected():
    # evaluates the expression -> returns the product, not the literal
    evaluated = Mock(lambda v: (200, "result: 1787569", {}, 5))
    out = SstiValidator().validate(finding("Server-side template injection", "CWE-1336"), evaluated)
    assert out.result == ValidationResult.CONFIRMED and "1787569" in out.evidence_desc

    # merely reflects the payload (contains the literal expression) -> not exploitable
    reflected = Mock(lambda v: (200, f"you said: {v}", {}, 5))
    out = SstiValidator().validate(finding("Server-side template injection", "CWE-1336"), reflected)
    assert out.result == ValidationResult.NOT_EXPLOITABLE


# ---------------------------------------------------------------- NoSQLi
def test_nosqli_boolean_differential():
    def fn(v):
        # TRUE payloads keep the baseline body; FALSE payloads shrink it
        if "=='2" in v or '=="2' in v or "1==2" in v:
            return (200, "denied", {}, 5)
        return (200, "welcome user, your dashboard is here", {}, 5)
    out = NoSqliValidator().validate(finding("NoSQL injection (boolean-blind)", "CWE-943"), Mock(fn))
    assert out.result == ValidationResult.CONFIRMED

    flat = Mock(lambda v: (200, "same", {}, 5))
    out = NoSqliValidator().validate(finding("NoSQL injection (boolean-blind)", "CWE-943"), flat)
    assert out.result == ValidationResult.INCONCLUSIVE   # no differential -> not dismissed


# ---------------------------------------------------------------- CRLF
def test_crlf_header_injection_confirmed():
    def fn(v):
        # a server that folds the injected CRLF emits the marker header
        if "%0d%0a" in v or "\r\n" in v or "%0a" in v:
            name = v.split("x-cvx-", 1)[1].split(":", 1)[0] if "x-cvx-" in v else ""
            if name:
                return (200, "ok", {f"x-cvx-{name}": "1"}, 5)
        return (200, "ok", {}, 5)
    out = CrlfValidator().validate(finding("CRLF / HTTP response-header injection", "CWE-113"), Mock(fn))
    assert out.result == ValidationResult.CONFIRMED and "response-header injection" in out.evidence_desc.lower()

    filtered = Mock(lambda v: (200, "ok", {}, 5))
    out = CrlfValidator().validate(finding("CRLF / HTTP response-header injection", "CWE-113"), filtered)
    assert out.result == ValidationResult.NOT_EXPLOITABLE


# ---------------------------------------------------------------- cmdi (active)
def test_cmdi_time_confirmed_on_delay():
    def fn(v):
        ms = 6500.0 if ("sleep 6" in v or "ping -c 6" in v or "ping -n 6" in v) else 40.0
        return (200, "ok", {}, ms)
    out = CmdInjectionTimeValidator().validate(finding("OS command injection (time-blind)", "CWE-78"), Mock(fn))
    assert out.result == ValidationResult.CONFIRMED and "command injection confirmed" in out.evidence_desc.lower()


def test_cmdi_time_not_confirmed_when_flat():
    flat = Mock(lambda v: (200, "ok", {}, 45.0))
    out = CmdInjectionTimeValidator().validate(finding("OS command injection (time-blind)", "CWE-78"), flat)
    assert out.result == ValidationResult.INCONCLUSIVE


# ---------------------------------------------------------------- engine gating
def test_active_validator_is_gated_and_labelled_intrusive():
    f = finding("OS command injection (time-blind)", "CWE-78")
    delay = Mock(lambda v: (200, "ok", {}, 6500.0 if "sleep 6" in v or "ping -c 6" in v else 40.0))
    # safe-by-default: without allow_active the intrusive validator does not run
    ValidationEngine([CmdInjectionTimeValidator()], delay, allow_active=False).validate([f])
    assert f.validation.attempted is False and f.status == FindingStatus.DETECTED

    g = finding("OS command injection (time-blind)", "CWE-78")
    ValidationEngine([CmdInjectionTimeValidator()],
                     Mock(lambda v: (200, "ok", {}, 6500.0 if "sleep 6" in v or "ping -c 6" in v else 40.0)),
                     allow_active=True).validate([g])
    assert g.status == FindingStatus.VALIDATED
    assert g.validation.method == ValidationMethod.INTRUSIVE


def test_ctx_allow_active_also_opens_the_gate():
    class Ctx:
        allow_active = True
        audit = None
    g = finding("OS command injection (time-blind)", "CWE-78")
    eng = ValidationEngine([CmdInjectionTimeValidator()],
                           Mock(lambda v: (200, "ok", {}, 6500.0 if "sleep 6" in v or "ping -c 6" in v else 40.0)))
    eng.validate([g], ctx=Ctx())
    assert g.status == FindingStatus.VALIDATED


def test_safe_validators_stay_safe_method():
    passwd = "root:x:0:0:root:/root:/bin/bash\n"
    f = finding("Path traversal / LFI", "CWE-22")
    eng = ValidationEngine([PathTraversalValidator()],
                           Mock(lambda v: (200, passwd, {}, 5) if "etc/passwd" in v else (200, "x", {}, 5)))
    eng.validate([f])
    assert f.status == FindingStatus.VALIDATED and f.validation.method == ValidationMethod.SAFE


# ---------------------------------------------------------------- planner coverage
def test_planner_counts_new_validators_and_marks_cmdi_active():
    planner = ValidationPlanner(validators=[v() for v in ALL_WEB_VALIDATORS])
    fs = [
        finding("Path traversal / LFI", "CWE-22"),
        finding("Server-side template injection", "CWE-1336"),
        finding("NoSQL injection (boolean-blind)", "CWE-943"),
        finding("CRLF / HTTP response-header injection", "CWE-113"),
        finding("OS command injection (time-blind)", "CWE-78"),
        finding("Reflected XSS", "CWE-79"),
        finding("SQL injection (error-based)", "CWE-89"),
    ]
    cov = planner.coverage(fs, allow_active=False)
    assert cov["total"] == 7
    assert cov["by_method"]["safe"] == 6          # all but cmdi are safe/auto
    assert cov["by_method"]["active"] == 1        # cmdi gated as active, not auto
    assert cov["auto_validatable"] == 6
    cov_active = planner.coverage(fs, allow_active=True)
    assert cov_active["auto_validatable"] == 7    # with authorization, cmdi auto-confirms too


def test_each_detector_class_has_a_validator():
    planner = ValidationPlanner(validators=[v() for v in ALL_WEB_VALIDATORS])
    for title, cat in [("Path traversal / LFI", "CWE-22"), ("Server-side template injection", "CWE-1336"),
                       ("NoSQL injection (boolean-blind)", "CWE-943"),
                       ("CRLF / HTTP response-header injection", "CWE-113"),
                       ("OS command injection (time-blind)", "CWE-78")]:
        plan = planner.plan_one(finding(title, cat), allow_active=True)
        assert plan.method in ("safe", "active"), f"{title} -> {plan.method}"
        assert plan.validator is not None
