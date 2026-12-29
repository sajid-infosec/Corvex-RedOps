"""P2-4b: identity & reachability correlation edges + the proven-path flag.

Extends the P2-4 toxic-combination chain engine (see tests/test_chains.py) with two new
edge kinds and sharpens the proven flag:

* ``identity-reuse``     a credential/secret and the service/login it unlocks, joined by a
                         shared identity — the same account/user/service-principal (works
                         across hosts) or an exposed credential on the service's own host.
* ``reachable-exposure`` an externally-reachable asset a discovery/attack-surface engine
                         found + an internal vulnerability on that same host.
* ``proven``             set only when a chain links an exploit-validated member (validated /
                         exploited status, or a *confirmed* validation result).

Identity/reachability are derived from data the model already carries (titles, evidence,
validation notes, asset metadata). Absent identities / reachability / validation each reduce
the output, never crash.
"""
from __future__ import annotations

from pentestiq.models import Asset, AssetType, Finding, Severity, FindingStatus
from pentestiq.models.finding import Evidence, Validation
from pentestiq.models.enums import ValidationResult
from pentestiq.attack import build_chains, annotate_chains, chains_for_report


def _f(title, category, host="https://app.test/x", tools=None, sev=Severity.HIGH,
       status=FindingStatus.DETECTED, atype=AssetType.WEB, evidence=None, metadata=None,
       validation=None):
    return Finding(asset=Asset(type=atype, identifier=host, metadata=metadata or {}),
                   title=title, category=category, severity=sev, source_tools=tools or [],
                   status=status, evidence=evidence or [], validation=validation or Validation())


def _rules(chains):
    return {c.rule for c in chains}


def _one(chains, rule):
    got = [c for c in chains if c.rule == rule]
    assert len(got) == 1, f"expected exactly one {rule}, got {[c.rule for c in chains]}"
    return got[0]


# --------------------------------------------------------------- identity edges
def test_identity_edge_shared_account_secret_to_service():
    # the Secrets engine finds a credential for svc_sql; a service scan finds svc_sql opens a
    # DB on a *different* host — the shared account ties them into one chain (cross-host reuse).
    secret = _f("Hardcoded database credential (username=svc_sql)", "CWE-798",
                host="https://app.test/", tools=["corvex-secrets"], atype=AssetType.CODEBASE)
    service = _f("Default credentials accepted on MSSQL (svc_sql:S3cr3tPass)", "default-creds",
                 host="db01.corp", tools=["netscan"], sev=Severity.CRITICAL)
    c = _one(build_chains([secret, service]), "identity-reuse")
    assert {m["title"] for m in c.members} == {secret.title, service.title}
    assert set(c.hosts) == {"app.test", "db01.corp"}            # the edge spans two hosts
    assert c.severity == "critical"                             # max member sev (default-creds)


def test_identity_edge_shared_email_leaked_cred_to_login():
    leaked = _f("Leaked credential alice@corp.com found in breach corpus", "CWE-200",
                host="corp.com", tools=["darkweb"], atype=AssetType.WEB)
    service = _f("Credentialed login accepted for alice@corp.com", "default-creds",
                 host="winrm01.corp", tools=["authscan"])
    c = _one(build_chains([leaked, service]), "identity-reuse")
    assert {m["title"] for m in c.members} == {leaked.title, service.title}


def test_identity_edge_same_host_credential_and_service_scan():
    # no shared account token, but an exposed key sits on the very host a scan reached unauth'd
    secret = _f("Private key committed in repo", "CWE-798", host="10.0.0.9", tools=["corvex-secrets"])
    service = _f("No authentication required on Redis", "no-auth", host="10.0.0.9",
                 tools=["netscan"], sev=Severity.CRITICAL)
    c = _one(build_chains([secret, service]), "identity-reuse")
    assert c.hosts == ["10.0.0.9"]


def test_identity_edge_requires_a_service_not_just_any_shared_identity():
    # a secret and a data-exposure that mention the same account but on different hosts: the
    # data finding is not a reachable service, so no identity edge (and no secret-to-data).
    secret = _f("Hardcoded credential (username=svc_sql)", "CWE-798", host="https://a.test/",
                tools=["corvex-secrets"])
    data = _f("IDOR leaks records for account svc_sql", "CWE-639", host="https://b.test/",
              tools=["web"])
    assert build_chains([secret, data]) == []


def test_identity_edge_needs_two_engines():
    # same engine on both sides -> not a cross-engine correlation, so no edge
    secret = _f("Hardcoded credential svc_sql in config", "CWE-798", tools=["netscan"])
    service = _f("Default credentials accepted (svc_sql:pw)", "default-creds", tools=["netscan"])
    assert "identity-reuse" not in _rules(build_chains([secret, service]))


def test_identity_edge_on_shared_fingerprint_is_redacted():
    # when the join is a raw secret fingerprint, the edge fires but never echoes the value
    tok = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
    leaked = _f(f"Leaked API token {tok} in breach corpus", "CWE-200", host="corp.com",
                tools=["darkweb"], atype=AssetType.WEB)
    service = _f(f"Token {tok} accepted by the API gateway", "default-creds",
                 host="gw.corp", tools=["authscan"])
    c = _one(build_chains([leaked, service]), "identity-reuse")
    assert tok not in c.key and tok not in c.narrative          # fingerprint stays redacted


def test_identity_edge_ignores_generic_words():
    # "user"/"password" and the like are not identities; nothing to join on
    secret = _f("Config contains a password field", "CWE-798", host="https://x.test/",
                tools=["corvex-secrets"])
    service = _f("Login form present (user/password)", "CWE-287", host="https://y.test/",
                 tools=["web"])
    assert "identity-reuse" not in _rules(build_chains([secret, service]))


# ----------------------------------------------------------- reachability edges
def test_reachability_edge_external_asset_to_internal_vuln():
    exposure = _f("Subdomain takeover: api.app.test (dangling CNAME)", "takeover",
                  host="api.app.test", tools=["corvex-easm"])
    vuln = _f("SQL injection in search parameter", "CWE-89", host="api.app.test",
              tools=["corvex-checks"], sev=Severity.MEDIUM)
    c = _one(build_chains([exposure, vuln]), "reachable-exposure")
    assert {m["title"] for m in c.members} == {exposure.title, vuln.title}
    assert c.hosts == ["api.app.test"]
    assert c.severity == "high"                 # a reachable medium is floored up to high


def test_reachability_edge_from_asset_metadata():
    # reachability can also come from asset metadata the discovery layer set
    exposure = _f("Host responded over HTTPS", "live-host", host="web01.corp",
                  tools=["netscan"], sev=Severity.INFO, metadata={"internet_facing": True})
    vuln = _f("Reflected XSS in query string", "CWE-79", host="web01.corp",
              tools=["corvex-checks"], sev=Severity.MEDIUM)
    assert "reachable-exposure" in _rules(build_chains([exposure, vuln]))


def test_reachability_absent_without_exposure_data():
    # the vuln is real but nothing says the host is reachable -> no edge (graceful: fewer edges)
    vuln = _f("SQL injection in search parameter", "CWE-89", host="api.app.test",
              tools=["corvex-checks"], sev=Severity.HIGH)
    assert "reachable-exposure" not in _rules(build_chains([vuln]))


def test_reachability_skips_low_severity_internal_findings():
    exposure = _f("Exposed subdomain api.app.test is internet-facing", "easm-exposure",
                  host="api.app.test", tools=["corvex-easm"])
    low = _f("Verbose Server header disclosed", "CWE-200", host="api.app.test",
             tools=["corvex-checks"], sev=Severity.LOW)
    assert "reachable-exposure" not in _rules(build_chains([exposure, low]))


# ----------------------------------------------------------------- proven flag
def test_proven_flag_set_when_identity_link_is_validated():
    secret = _f("Hardcoded credential (username=svc_sql)", "CWE-798", host="https://app.test/",
                tools=["corvex-secrets"], atype=AssetType.CODEBASE)
    service = _f("Default credentials accepted (svc_sql:pw)", "default-creds", host="db01.corp",
                 tools=["netscan"], sev=Severity.HIGH, status=FindingStatus.VALIDATED)
    c = _one(build_chains([secret, service]), "identity-reuse")
    assert c.proven is True and c.severity == "critical"        # proof floors at critical


def test_proven_flag_set_on_confirmed_validation_result_not_status():
    # a DETECTED finding whose validation RESULT is confirmed still counts as proven
    exposure = _f("Subdomain takeover: api.app.test", "takeover", host="api.app.test",
                  tools=["corvex-easm"])
    vuln = _f("SQL injection", "CWE-89", host="api.app.test", tools=["corvex-checks"],
              sev=Severity.MEDIUM,
              validation=Validation(attempted=True, result=ValidationResult.CONFIRMED))
    c = _one(build_chains([exposure, vuln]), "reachable-exposure")
    assert c.proven is True and c.severity == "critical"


def test_proven_flag_unset_when_nothing_is_validated():
    secret = _f("Hardcoded credential (username=svc_sql)", "CWE-798", host="https://app.test/",
                tools=["corvex-secrets"], atype=AssetType.CODEBASE)
    service = _f("Default credentials accepted (svc_sql:pw)", "default-creds", host="db01.corp",
                 tools=["netscan"], sev=Severity.HIGH,
                 validation=Validation(attempted=True, result=ValidationResult.INCONCLUSIVE))
    c = _one(build_chains([secret, service]), "identity-reuse")
    assert c.proven is False


# -------------------------------------------------- annotation / report surface
def test_new_edges_annotate_members_and_report_counts_proven():
    secret = _f("Hardcoded credential (username=svc_sql)", "CWE-798", host="https://app.test/",
                tools=["corvex-secrets"], atype=AssetType.CODEBASE)
    service = _f("Default credentials accepted (svc_sql:pw)", "default-creds", host="db01.corp",
                 tools=["netscan"], sev=Severity.HIGH, status=FindingStatus.VALIDATED)
    findings = [secret, service]
    chains = build_chains(findings)
    assert annotate_chains(findings, chains) == 2
    for f in findings:
        assert any(e.type == "chain" for e in f.evidence)
        assert f.risk_score is not None and f.risk_score >= 85.0     # proven floor
    rep = chains_for_report(findings)
    assert rep["total"] >= 1 and rep["proven"] >= 1
    assert "identity-reuse" in {c["rule"] for c in rep["chains"]}


# --------------------------------------------------------------- graceful degrade
def test_graceful_degrade_no_identities_no_reachability():
    # roles present but no identity/reachability signal -> other rules still work, no new edges,
    # and nothing raises on findings with empty evidence / default validation.
    plain = _f("Missing security header", "CWE-693", tools=["web"])
    secret = _f("Hardcoded API key in JS", "CWE-798", tools=["secrets"])
    data = _f("IDOR reads other users' records", "CWE-639", tools=["web"])
    chains = build_chains([plain, secret, data])
    assert _rules(chains) == {"secret-to-data"}                 # unchanged legacy behaviour
    assert "identity-reuse" not in _rules(chains)
    assert "reachable-exposure" not in _rules(chains)


def test_graceful_degrade_empty_and_report_shape():
    assert build_chains([]) == []
    assert build_chains(None) == []
    rep = chains_for_report([])
    assert rep == {"chains": [], "total": 0, "proven": 0}


def test_graceful_degrade_findings_missing_optional_fields():
    # an exposure whose asset carries odd metadata types, and a finding with no evidence:
    # extraction must not raise.
    exposure = _f("Host is internet-facing", "live-host", host="h1.corp", tools=["discovery"],
                  metadata={"internet_facing": True, "ports": [80, 443], "note": None})
    vuln = _f("Command injection", "CWE-78", host="h1.corp", tools=["corvex-checks"],
              sev=Severity.CRITICAL,
              evidence=[Evidence(type="http", ref="h1.corp:443", description="payload ok")])
    chains = build_chains([exposure, vuln])
    assert "reachable-exposure" in _rules(chains)
