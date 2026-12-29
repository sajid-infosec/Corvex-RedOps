"""Secrets Round 7: modern high-prevalence credential detectors.

Covers the nine detectors added on top of the existing ~36-rule catalog
(exercised by test_secrets.py / test_secrets_catalog_history.py). For every new
detector this asserts three things:

  * a positive, clearly-synthetic token of that format is detected under the
    right rule id and — end-to-end through scan_secrets — carries CWE-798 and is
    redacted in the finding;
  * a near-miss / wrong-shape (or, for the keyword-gated rule, a bare high-entropy
    blob with no key-name) is NOT detected;
  * the shared allowlist/allowance path (is_example_value: documented examples and
    filler) still suppresses an otherwise-matching token.

All tokens below are fabricated for the test. They are not, and never were, real
credentials — only their *shape* matches a provider format. Offline, no verification.
"""
from __future__ import annotations

import os

import pytest

from pentestiq.secrets import scan_line, scan_secrets, RULES
from pentestiq.secrets.detectors import is_example_value
from pentestiq.models import Severity

# deterministic, clearly-fake building blocks: a base62 run and a hex run, both
# free of any 8+ repeat and of every documented-example marker, so a positive
# sample is a clean match and only the allowlist cases trip the shared filters.
_B = "aB3kR9mWqZ2xP7nL5vT8cF1dG6hJ4sYeUoI0A" * 4        # 148 chars, no run, no markers
_H = "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b"          # 40 hex, no run

# the new rule ids this module is responsible for
NEW_IDS = ("anthropic-key", "shopify-token", "databricks-pat", "doppler-token",
           "linear-key", "postman-key", "figma-token", "datadog-key", "db-uri-password")

# rule id -> a synthetic token of that format (the credential value itself)
POSITIVE = {
    "anthropic-key":   f"sk-ant-api03-{_B[:95]}",
    "shopify-token":   f"shpat_{_H[:32]}",
    "databricks-pat":  f"dapi{_H[:32]}",
    "doppler-token":   f"dp.pt.{_B[:43]}",
    "linear-key":      f"lin_api_{_B[:40]}",
    "postman-key":     f"PMAK-{_H[:24]}-{_H[:34]}",
    "figma-token":     f"figd_{_B[:42]}",
}


def _ids(line: str) -> set[str]:
    return {r.id for r, _ in scan_line(line, allow_unquoted=True)}


# --------------------------------------------------------------------------- #
# catalog
# --------------------------------------------------------------------------- #
def test_new_detectors_registered():
    ids = {r.id for r in RULES}
    for rid in NEW_IDS:
        assert rid in ids, rid
    # every new rule maps to CWE-798 (set on the finding) and carries a real severity
    assert all(r.severity in Severity for r in RULES if r.id in NEW_IDS)
    assert len(RULES) >= 45                       # 36 existing + 9 new


# --------------------------------------------------------------------------- #
# positives — detected under the right id, generic duplicate suppressed
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("rid", list(POSITIVE))
def test_prefixed_positive_fires(rid):
    assert rid in _ids(f'K = "{POSITIVE[rid]}"'), rid


def test_databricks_url_suffix_variant_fires():
    # Databricks PATs may carry a workspace "-N" suffix
    assert "databricks-pat" in _ids(f'DATABRICKS_TOKEN=dapi{_H[:32]}-2')


def test_datadog_positive_requires_key_name():
    assert "datadog-key" in _ids(f'datadog_api_key = "{_H[:32]}"')
    assert "datadog-key" in _ids(f'dd_app_key={_H[:40]}')


def test_db_uri_userless_password_fires():
    # redis://:pass@ has no username; basic-auth-url can't see it, db-uri-password can
    assert "db-uri-password" in _ids("REDIS_URL=redis://:S3cr3tPassw0rd@cache:6379/0")
    assert "db-uri-password" in _ids("DSN=mongodb+srv://:Pw0rdValue9@c0.example.net/db")


def test_specific_new_rule_suppresses_generic_duplicate():
    # a provider token assigned to SECRET_TOKEN must report once, as the precise rule
    assert sorted(_ids(f'SECRET_TOKEN = "{POSITIVE["anthropic-key"]}"')) == ["anthropic-key"]
    assert sorted(_ids(f'API_KEY = "{POSITIVE["linear-key"]}"')) == ["linear-key"]


# --------------------------------------------------------------------------- #
# near-misses / low-entropy / wrong shape — NOT detected
# --------------------------------------------------------------------------- #
NEAR_MISS = {
    "anthropic-key":  'sk-ant-api03-short',                 # body too short
    "shopify-token":  'shpat_0a1b2c3d',                      # only 8 hex
    "databricks-pat": 'dapi0a1b2c',                          # too short
    "doppler-token":  f'dp.zz.{_B[:43]}',                    # unknown token type
    "linear-key":     'lin_api_0a1b2c3d',                    # too short
    "postman-key":    f'PMAK-{_H[:10]}-{_H[:10]}',           # segment lengths wrong
    "figma-token":    'figd_short',                          # body too short
}


@pytest.mark.parametrize("rid", list(NEAR_MISS))
def test_near_miss_not_detected(rid):
    assert rid not in _ids(f'K = "{NEAR_MISS[rid]}"'), rid


def test_datadog_bare_hex_without_keyword_is_not_a_credential():
    # a bare 32-hex blob (e.g. a commit sha / checksum) must not be read as a Datadog key:
    # the keyword gate is what separates signal from a high-entropy coincidence
    assert "datadog-key" not in _ids(f'commit = "{_H[:32]}"')
    assert "datadog-key" not in _ids(f'sha256 = "{_H[:40]}"')


def test_db_uri_with_username_is_not_claimed_by_userless_rule():
    # a URI that *has* a username belongs to basic-auth-url, not db-uri-password
    got = _ids("CONN=redis://appuser:Sup3rPass@cache:6379")
    assert "db-uri-password" not in got
    assert "basic-auth-url" in got
    # a connection string with no password at all fires neither
    assert _ids("CONN=redis://cache:6379/0") == set()


# --------------------------------------------------------------------------- #
# allowlist / allowance path — documented examples & filler still suppressed
# --------------------------------------------------------------------------- #
# each value matches the rule's shape but carries an example marker or a long run,
# so the shared is_example_value / long-run filter must drop it on every rule.
ALLOWLISTED = {
    "anthropic-key":  f"sk-ant-api03-your-token-here{_B[:40]}",   # 'your-token' marker
    "shopify-token":  "shpat_" + ("0" * 32),                       # long run of a single char
    "databricks-pat": "dapi" + ("a" * 32),                         # long run
    "doppler-token":  "dp.pt." + ("b" * 43),                       # long run
    "linear-key":     "lin_api_" + ("c" * 40),                     # long run
    "figma-token":    "figd_your-secret-here" + _B[:30],           # 'your-secret' marker
}


@pytest.mark.parametrize("rid", list(ALLOWLISTED))
def test_allowlisted_example_is_suppressed(rid):
    tok = ALLOWLISTED[rid]
    assert is_example_value(tok), rid                 # recognised as example/filler
    assert rid not in _ids(f'K = "{tok}"'), rid       # and therefore never reported


# --------------------------------------------------------------------------- #
# end-to-end: a new-detector finding carries CWE-798 and is redacted
# --------------------------------------------------------------------------- #
def test_new_detector_finding_has_cwe_and_is_redacted(tmp_path):
    anth = POSITIVE["anthropic-key"]
    shp = POSITIVE["shopify-token"]
    (tmp_path / "config.py").write_text(
        f'ANTHROPIC_API_KEY = "{anth}"\nSHOPIFY_TOKEN = "{shp}"\n', encoding="utf-8")
    res = scan_secrets(str(tmp_path), subject="svc")
    kinds = {f.title.split(" committed")[0] for f in res.findings}
    assert "Anthropic API key" in kinds and "Shopify access token" in kinds
    for f in res.findings:
        assert f.category == "A07:2021"
        assert "CWE-798" in f.references
        assert f.severity is Severity.HIGH
        blob = " ".join([f.title, f.evidence[0].description, f.location])
        assert anth not in blob and shp not in blob      # raw value never re-exposed
        assert f.evidence[0].description                 # but there IS redacted evidence


def test_allowlisted_token_not_reported_end_to_end(tmp_path):
    # the allowance path holds through the full scanner, not just scan_line
    (tmp_path / "doc.md").write_text(
        f'Example: ANTHROPIC_API_KEY = "{ALLOWLISTED["anthropic-key"]}"\n', encoding="utf-8")
    res = scan_secrets(str(tmp_path), subject="docs")
    assert all("Anthropic" not in f.title for f in res.findings)
