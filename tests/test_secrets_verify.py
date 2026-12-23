"""Secrets P2-5b-2: RoE-gated live credential verification.

A found credential can be checked against its provider's read-only identity
endpoint; a verified-live hit becomes CRITICAL + validated. These tests inject a
fake verifier (no network), and assert the raw secret is never stored, that AWS
key ids are paired with their secret, and that off / offline / unavailable paths
degrade cleanly. The real provider verifier lives in the cloud engine (Premium)."""
from __future__ import annotations

import os
import secrets as _secrets
import string

import pytest

from pentestiq.secrets import scan_secrets
from pentestiq.secrets import scanner as _scanner
from pentestiq.models import ValidationResult, ValidationMethod, Severity


@pytest.fixture(autouse=True)
def _online(monkeypatch):
    # the suite's conftest forces PENTESTIQ_INTEL_OFFLINE=1; clear it so the active
    # verification path runs (the injected verifier makes no real network calls).
    monkeypatch.delenv("PENTESTIQ_INTEL_OFFLINE", raising=False)


def _rand(n: int, alpha: str = string.ascii_letters + string.digits) -> str:
    return "".join(_secrets.choice(alpha) for _ in range(n))


class _FakeVerifier:
    """Records calls; returns configurable statuses. Mirrors Verifier.check/summary."""
    def __init__(self, status_by_kind=None):
        self.calls = []
        self._summary = {}
        self._status_by_kind = status_by_kind or {}

    def check(self, kind, value, pair=None):
        self.calls.append((kind, value, pair))
        st = self._status_by_kind.get(kind, "valid")
        res = {"status": st}
        if st == "valid":
            res["identity"] = f"{kind} user alice"
        elif st == "error":
            res["detail"] = "HTTP 500"
        self._summary[st] = self._summary.get(st, 0) + 1
        return res

    @property
    def summary(self):
        return dict(self._summary)


def _repo_with(tmp_path, body: str) -> str:
    (tmp_path / "app.env").write_text(body)
    return str(tmp_path)


def test_live_github_token_becomes_critical_and_validated(tmp_path):
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    fv = _FakeVerifier()
    r = scan_secrets(path, verify=True, verifier=fv)
    gh = next(f for f in r.findings if "GitHub" in f.title)
    assert gh.severity == Severity.CRITICAL
    assert gh.validation.result == ValidationResult.CONFIRMED
    assert gh.validation.method == ValidationMethod.INTRUSIVE
    assert "VERIFIED LIVE" in (gh.validation.notes or "")
    assert fv.calls and fv.calls[0][0] == "github-token"
    assert r.verification == {"valid": 1}


def test_aws_key_id_paired_with_secret_in_same_file(tmp_path):
    akid = "AKIA" + _rand(16, string.ascii_uppercase + string.digits)
    asec = _rand(40, string.ascii_letters + string.digits + "/+")
    path = _repo_with(tmp_path, f'aws_access_key_id={akid}\naws_secret_access_key = "{asec}"\n')
    fv = _FakeVerifier()
    r = scan_secrets(path, verify=True, verifier=fv)
    aws_call = next(c for c in fv.calls if c[0] == "aws-access-key-id")
    assert aws_call[2] is not None            # the secret was supplied as the pair


def test_raw_secret_is_never_stored(tmp_path):
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    r = scan_secrets(path, verify=True, verifier=_FakeVerifier())
    blob = repr([(f.title, f.location, [e.description for e in f.evidence],
                  f.validation.notes) for f in r.findings])
    assert ghp not in blob                    # only redacted + identity, never the value


def test_invalid_credential_recorded_not_exploitable(tmp_path):
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    fv = _FakeVerifier(status_by_kind={"github-token": "invalid"})
    r = scan_secrets(path, verify=True, verifier=fv)
    gh = next(f for f in r.findings if "GitHub" in f.title)
    assert gh.validation.result == ValidationResult.NOT_EXPLOITABLE
    assert gh.severity != Severity.CRITICAL   # not escalated


def test_error_status_is_inconclusive(tmp_path):
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    fv = _FakeVerifier(status_by_kind={"github-token": "error"})
    r = scan_secrets(path, verify=True, verifier=fv)
    gh = next(f for f in r.findings if "GitHub" in f.title)
    assert gh.validation.result == ValidationResult.INCONCLUSIVE


def test_verify_off_by_default(tmp_path):
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    r = scan_secrets(path)
    assert r.verification is None and r.verify_error is None
    gh = next(f for f in r.findings if "GitHub" in f.title)
    assert gh.validation.result == ValidationResult.NOT_ATTEMPTED


def test_offline_skips_verification(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    fv = _FakeVerifier()
    r = scan_secrets(path, verify=True, verifier=fv)
    assert r.verification is None
    assert "offline" in (r.verify_error or "")
    assert fv.calls == []                      # never reached out


def test_verifier_unavailable_is_graceful(tmp_path, monkeypatch):
    monkeypatch.setattr(_scanner, "_secret_verify", None)
    ghp = "ghp_" + _rand(36)
    path = _repo_with(tmp_path, f"GH_TOKEN={ghp}\n")
    r = scan_secrets(path, verify=True)        # no verifier injected, none in-repo
    assert r.verification is None
    assert "unavailable" in (r.verify_error or "")


def test_non_verifiable_secret_not_checked(tmp_path):
    # a Stripe key has no identity endpoint -> not a verification candidate
    path = _repo_with(tmp_path, f"STRIPE=sk_live_{_rand(28)}\n")
    fv = _FakeVerifier()
    r = scan_secrets(path, verify=True, verifier=fv)
    assert fv.calls == []
    assert r.verification == {}                # verification ran, nothing to verify


def test_cloud_verifier_importable_when_present():
    # in the Premium edition the real verifier is wired in; in Community it's absent
    if _scanner._secret_verify is None:
        pytest.skip("verifier not in this edition")
    assert hasattr(_scanner._secret_verify, "Verifier")
    assert hasattr(_scanner._secret_verify, "escalate")
