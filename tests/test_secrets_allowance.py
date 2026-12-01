"""L-8: the secret scanner ignores documented example keys and filler, and
reports secrets in test / fixture / example code at low severity for review."""
from __future__ import annotations

from pentestiq.models import Confidence, Severity
from pentestiq.secrets import scan_secrets
from pentestiq.secrets.detectors import scan_line
from pentestiq.secrets.scanner import is_test_path

REAL_AWS = "AKIAZ7Q4M2XK5R3T6W2P"
REAL_GH = "ghp_" + "Q8mZ3kT1vR6yW9pL2nX5cB7dF0hJ4sA1eG3u"


def _ids(line):
    return [r.id for r, _ in scan_line(line)]


def test_documented_examples_and_filler_are_not_secrets():
    for line in ('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
                 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
                 'STRIPE = "' + "sk_" + "live_" + "x" * 24 + '"',   # built at runtime: no key-shaped literal in the repo
                 'k = "AKIA0000000000000000"',
                 'token = "ghp_YOUR_TOKEN_HEREYOUR_TOKEN_HEREYOUR_T"'):
        assert _ids(line) == [], line


def test_real_looking_keys_still_fire():
    assert "aws-access-key-id" in _ids(f'k = "{REAL_AWS}"')
    assert "github-pat" in _ids(f'GH = "{REAL_GH}"')


def test_test_paths():
    for p in ("tests/test_api.py", "src/__tests__/a.js", "app/fixtures/keys.json", "pkg/foo_test.go",
              "web/login.spec.ts", "examples/config.py", "conftest.py", "testdata/x.txt"):
        assert is_test_path(p), p
    for p in ("src/config.py", "app/contest/entry.py", "latest/main.go", "attestation/key.py"):
        assert not is_test_path(p), p


def test_secrets_in_test_code_are_low_and_labelled(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "config.py").write_text(f'AWS = "{REAL_AWS}"\n', encoding="utf-8")
    (tmp_path / "tests" / "test_aws.py").write_text(f'AWS = "{REAL_AWS}"\n', encoding="utf-8")
    res = scan_secrets(str(tmp_path))
    by_file = {(f.asset.metadata or {})["file"].replace("\\", "/"): f for f in res.findings}
    live, fixture = by_file["src/config.py"], by_file["tests/test_aws.py"]
    assert live.severity == Severity.HIGH and "committed in config.py" in live.title
    assert fixture.severity == Severity.LOW and fixture.confidence == Confidence.LOW
    assert "test or example code" in fixture.title and "likely a fixture" in fixture.evidence[0].description
    assert REAL_AWS not in fixture.evidence[0].description          # still redacted
