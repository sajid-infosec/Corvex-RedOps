"""Attack-path-to-impact (pentestiq.attack.paths): phase classification, cross-asset
linking, validation-weighted business-impact scoring, and report surfacing.

Distinct from test_attack_path.py (the 12-tactic ATT&CK graph, graph.py): this
covers the five-phase, cross-asset, 0-100 impact-scored layer.
"""
from __future__ import annotations

from pentestiq.attack import (build_impact_paths, impact_paths_summary,
                              impact_paths_for_report, classify_phase, CWE_PHASE,
                              PHASES)
from pentestiq.models import (Finding, Asset, AssetType, Severity, Engagement,
                              Scope, FindingStatus)
from pentestiq.core.analysis import analyze


def _f(title, cat, sev, refs=None, ident="https://app.example.com", loc=None,
       status=FindingStatus.DETECTED):
    return Finding(asset=Asset(type=AssetType.WEB, identifier=ident), title=title,
                   category=cat, severity=sev, references=refs or [], location=loc,
                   status=status)


def _analyzed(findings):
    """Build + run the real engine pipeline (risk score, ATT&CK ids, correlation_id)."""
    eng = Engagement(name="e", scope=Scope(name="s"))
    eng.add_findings(findings)
    analyze(eng)
    return eng


# --- (1) cross-asset-on-one-host chain: initial-access -> priv-esc -> impact ----
def test_single_asset_chain_reaches_impact_high_score():
    eng = _analyzed([
        _f("Hardcoded DB credentials", "A07:2021", Severity.HIGH, ["CWE-798"], loc="/config"),
        _f("Authentication bypass (JWT none alg)", "A07:2021", Severity.HIGH, ["CWE-287"], loc="/login"),
        _f("IDOR reads other users' records", "A01:2021", Severity.HIGH, ["CWE-639"], loc="/api/account"),
    ])
    paths = build_impact_paths(eng.findings)
    assert len(paths) == 1
    p = paths[0]

    # ordered along the kill chain: initial-access -> privilege-escalation -> impact
    assert [n.phase for n in p.nodes] == ["initial-access", "privilege-escalation", "impact"]
    assert [n.phase_rank for n in p.nodes] == sorted(n.phase_rank for n in p.nodes)

    assert p.reaches_impact is True
    assert p.impact_score >= 60 and p.impact_label in ("high", "critical")   # a "high" score
    assert p.host == "app.example.com"
    assert len(p.member_finding_ids) == 3            # every step tagged
    # one-line human narrative, mentioning host and the ordered steps
    assert p.narrative and p.host in p.narrative
    assert "initial-access" in p.narrative and "impact" in p.narrative


# --- (2) a lone low finding produces no path ------------------------------------
def test_lone_low_finding_no_path():
    # TLS 1.0 alone is a foothold enabler (initial-access) that reaches nothing
    eng = _analyzed([_f("TLS 1.0 supported", "A02:2021", Severity.LOW, ["CWE-319"])])
    assert build_impact_paths(eng.findings) == []
    # and a finding that maps to no path phase at all also yields nothing
    eng2 = _analyzed([_f("Verbose error stack trace", "A09:2021", Severity.LOW, ["CWE-209"])])
    assert build_impact_paths(eng2.findings) == []


# --- (3) a validated path outranks the identical theoretical one ----------------
def test_validated_path_scores_higher_than_unvalidated():
    def two(status):
        eng = _analyzed([
            _f("SQL injection", "A03:2021", Severity.HIGH, ["CWE-89"], ident="https://v.example.com",
               loc="/search", status=status),
            _f("IDOR exposes records", "A01:2021", Severity.HIGH, ["CWE-639"], ident="https://v.example.com",
               loc="/api", status=status),
        ])
        return build_impact_paths(eng.findings)[0]

    theoretical = two(FindingStatus.DETECTED)
    proven = two(FindingStatus.VALIDATED)

    assert not any(n.validated for n in theoretical.nodes)
    assert all(n.validated for n in proven.nodes)
    # same findings, same phases, same severities — validation is the only difference
    assert [n.phase for n in proven.nodes] == [n.phase for n in theoretical.nodes]
    assert proven.impact_score > theoretical.impact_score    # proof outranks theory
    assert _rank(proven.impact_label) >= _rank(theoretical.impact_label)


def _rank(label):
    return {"low": 0, "medium": 1, "high": 2, "critical": 3}[label]


# --- (4) findings on two linked assets (same host) chain into one path ----------
def test_cross_asset_findings_chain_by_host():
    eng = _analyzed([
        # two DIFFERENT asset records that share a host (different ports/paths)
        _f("Hardcoded credentials", "A07:2021", Severity.HIGH, ["CWE-798"],
           ident="https://shop.example.com", loc="/config"),
        _f("RCE via unsafe deserialization", "A08:2021", Severity.CRITICAL, ["CWE-502"],
           ident="https://shop.example.com:8443/api", loc="/import"),
    ])
    paths = build_impact_paths(eng.findings)

    assert len(paths) == 1                       # linked across the two assets, not two paths
    p = paths[0]
    assert p.host == "shop.example.com"
    assert len(p.assets) == 2                     # both asset records represented
    # the engine assigned two distinct correlation_ids (host:port vs host); the path
    # reuses and collapses them rather than forking its own grouping
    assert len(p.correlation_ids) == 2
    assert [n.phase for n in p.nodes] == ["initial-access", "execution"]
    assert p.reaches_impact is False              # reached execution, not the impact phase
    assert p.impact_label in ("medium", "high", "critical")  # still a real path, scored


# --- the documented CWE -> phase table (the four anchor rules) ------------------
def test_cwe_phase_table_anchors_documented():
    # SQLi / RCE / SSTI -> execution
    assert CWE_PHASE["89"] == "execution"
    assert CWE_PHASE["78"] == "execution"
    assert CWE_PHASE["1336"] == "execution"
    # exposed creds / secrets -> initial-access
    assert CWE_PHASE["798"] == "initial-access"
    assert CWE_PHASE["522"] == "initial-access"
    # auth bypass -> privilege-escalation
    assert CWE_PHASE["287"] == "privilege-escalation"
    assert CWE_PHASE["306"] == "privilege-escalation"
    # IDOR / BOLA / path-traversal -> impact (data)
    assert CWE_PHASE["639"] == "impact"
    assert CWE_PHASE["22"] == "impact"
    assert set(CWE_PHASE.values()) <= set(PHASES)


def test_classify_falls_back_to_keywords_then_attack_tactic():
    # no CWE anywhere: the title keyword decides
    assert classify_phase(_f("Server-Side Request Forgery to metadata", None, Severity.HIGH)) == "lateral-movement"
    # no CWE, no keyword: falls back to the ATT&CK tactic of the finding's FIRST mapped
    # technique (conservative). A03's first technique is Exploit-Public-Facing-App,
    # so an otherwise-unrecognized A03 finding lands at initial-access, not deeper.
    assert classify_phase(_f("Weird injection thing", "A03:2021", Severity.HIGH)) == "initial-access"
    # recon/monitoring-only finding fits no path phase
    assert classify_phase(_f("Logging and monitoring gaps", "A09:2021", Severity.LOW)) is None


# --- report surfacing -----------------------------------------------------------
def test_summary_shape_for_report():
    eng = _analyzed([
        _f("SQL injection", "A03:2021", Severity.CRITICAL, ["CWE-89"], loc="/s"),
        _f("IDOR", "A01:2021", Severity.HIGH, ["CWE-639"], loc="/a"),
    ])
    s = impact_paths_summary(build_impact_paths(eng.findings))
    assert s["total"] == 1 and s["reaching_impact"] == 1
    assert s["max_impact_score"] == s["top"]["impact_score"]
    top = s["top"]
    assert top["nodes"] and top["narrative"] and top["impact_label"]
    assert top["nodes"][0]["phase"] in PHASES
    assert "attack" in top["nodes"][0]            # ATT&CK ids reused into the report
    # convenience one-call form agrees
    assert impact_paths_for_report(eng.findings)["total"] == 1


def test_false_positive_and_remediated_excluded():
    fp = _f("SQL injection", "A03:2021", Severity.CRITICAL, ["CWE-89"], loc="/s",
            status=FindingStatus.FALSE_POSITIVE)
    rem = _f("IDOR", "A01:2021", Severity.HIGH, ["CWE-639"], loc="/a",
             status=FindingStatus.REMEDIATED)
    assert build_impact_paths([fp, rem]) == []


def test_empty_input():
    assert build_impact_paths([]) == []
    assert impact_paths_summary([]) == {"paths": [], "total": 0, "reaching_impact": 0,
                                        "max_impact_score": 0, "top": None}
