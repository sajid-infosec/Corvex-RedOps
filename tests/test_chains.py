"""P2-4a: deterministic cross-engine toxic-combination chains."""
from __future__ import annotations

from pentestiq.models import Asset, AssetType, Finding, Severity, FindingStatus, Engagement
from pentestiq.attack import build_chains, annotate_chains, chains_for_report
from pentestiq.core.analysis import analyze


def _f(title, category, host="https://app.test/x", tools=None, sev=Severity.HIGH, status=FindingStatus.DETECTED):
    return Finding(asset=Asset(type=AssetType.WEB, identifier=host), title=title, category=category,
                   severity=sev, source_tools=tools or [], status=status)


def test_secret_to_data_same_host():
    secret = _f("Hardcoded API key in JS", "CWE-798", tools=["secrets"])
    data = _f("IDOR reads other users' records", "CWE-639", tools=["web"])
    chains = build_chains([secret, data])
    assert len(chains) == 1
    c = chains[0]
    assert c.rule == "secret-to-data" and c.hosts == ["app.test"]
    assert {m["title"] for m in c.members} == {"Hardcoded API key in JS", "IDOR reads other users' records"}
    assert c.severity in ("high", "critical")


def test_secret_and_data_on_different_hosts_do_not_chain():
    secret = _f("Hardcoded API key", "CWE-798", host="https://a.test/", tools=["secrets"])
    data = _f("IDOR", "CWE-639", host="https://b.test/", tools=["web"])
    assert build_chains([secret, data]) == []


def test_leaked_credential_to_login():
    leaked = _f("Leaked credential found in breach corpus", "CWE-200", tools=["darkweb"])
    login = _f("Authentication bypass on login", "CWE-287", tools=["web"])
    chains = build_chains([leaked, login])
    assert any(c.rule == "leaked-cred-to-login" for c in chains)


def test_ssrf_to_internal_asset():
    ssrf = _f("Blind SSRF in webhook", "CWE-918", tools=["web"])
    internal = _f("Redis exposed without auth", "CWE-306", host="10.0.0.5", tools=["infra"])
    chains = build_chains([ssrf, internal])
    assert any(c.rule == "ssrf-to-internal" for c in chains)


def test_cloud_public_to_secret():
    cloud = _f("Public storage bucket exposed to anonymous read", "CWE-284", tools=["cloud"])
    secret = _f("Access key in object", "CWE-798", tools=["secrets"])
    chains = build_chains([cloud, secret])
    assert any(c.rule == "cloud-public-to-secret" for c in chains)


def test_proven_flag_when_a_member_is_validated():
    secret = _f("Hardcoded API key", "CWE-798", tools=["secrets"])
    data = _f("IDOR", "CWE-639", tools=["web"], status=FindingStatus.VALIDATED)
    c = build_chains([secret, data])[0]
    assert c.proven is True and c.severity == "critical"   # proven floor is critical-weighted


def test_no_chains_when_roles_absent():
    assert build_chains([_f("Missing security header", "CWE-693", tools=["web"])]) == []


def test_annotate_adds_evidence_and_bumps_risk():
    secret = _f("Hardcoded API key", "CWE-798", tools=["secrets"])
    data = _f("IDOR", "CWE-639", tools=["web"])
    findings = [secret, data]
    chains = build_chains(findings)
    n = annotate_chains(findings, chains)
    assert n == 2
    for f in findings:
        assert any(e.type == "chain" for e in f.evidence)
        assert f.risk_score is not None and f.risk_score >= 75.0


def test_analyze_pipeline_computes_and_annotates_chains():
    eng = Engagement(name="t")
    eng.findings.extend([_f("Hardcoded API key", "CWE-798", tools=["secrets"]),
                         _f("IDOR", "CWE-639", tools=["web"])])
    analyze(eng)
    assert all(any(e.type == "chain" for e in f.evidence) for f in eng.findings)


def test_chains_for_report_shape():
    out = chains_for_report([_f("Hardcoded API key", "CWE-798", tools=["secrets"]),
                             _f("IDOR", "CWE-639", tools=["web"])])
    assert out["total"] == 1 and out["chains"][0]["rule"] == "secret-to-data"


def test_chains_api_endpoint():
    import tempfile, os
    from fastapi.testclient import TestClient
    from pentestiq.api.app import create_app
    from pentestiq.storage import SqliteEngagementStore, SqliteAuthStore
    from pentestiq.auth.service import AuthService

    d = tempfile.mkdtemp(); db = os.path.join(d, "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), "test-secret", 3600)
    c = TestClient(create_app(store=store, auth=auth))
    tok = c.post("/auth/register", json={"tenant_name": "T", "username": "o",
                                         "password": "password1234"}).json()["token"]
    H = {"Authorization": f"Bearer {tok}"}
    tid = c.get("/me", headers=H).json()["tenant_id"]
    eng = Engagement(name="t")
    eng.findings.extend([_f("Hardcoded API key", "CWE-798", tools=["secrets"]),
                         _f("IDOR", "CWE-639", tools=["web"])])
    store.create(tid, eng, status="completed")
    r = c.get(f"/engagements/{eng.id}/chains", headers=H)
    assert r.status_code == 200 and r.json()["total"] >= 1
