"""The write-up model may not invent: checked, not only asked for in the prompt.

A model's text that names a CVE, CWE, IP address or URL host not in its input, or a summary
that changes the numbers, is not used; a confirmed finding is never turned into a false
positive by a model reading its text. Found with a small local model in a live run on
2 Dec 2026.
"""
from __future__ import annotations

import json

from pentestiq.ai import analyst as AN
from pentestiq.ai import guard
from pentestiq.ai import provider as PV
from pentestiq.models import Asset, AssetType, Confidence, Evidence, Finding, Severity


def _finding(title="SQL injection (error-based) in parameter 'q'", sev=Severity.CRITICAL, status="detected"):
    a = Asset(type=AssetType.WEB, identifier="https://shop.example.test")
    return Finding(asset=a, title=title, category="A03:2021", severity=sev, confidence=Confidence.HIGH,
                   location="/search?q", source_tools=["corvex-fuzz"], status=status,
                   evidence=[Evidence(type="http", ref="GET /search?q=juice'", description="SQLITE_ERROR syntax error")])


class Fake(PV.AIProvider):
    name = "fake"

    def __init__(self, payload):
        self.payload = payload

    def available(self):
        return True

    def chat(self, system, prompt, **kw):
        return self.payload if isinstance(self.payload, str) else json.dumps(self.payload)


# ------------------------------------------------------------------ the check itself

def test_invented_names_what_the_source_does_not_have():
    src = "SQL injection at https://shop.example.test/search (CWE-89) from 10.0.0.5"
    assert guard.invented("See CWE-89 on https://shop.example.test/x via 10.0.0.5", src) == []
    assert guard.invented("Exploit CVE-2021-44228 from 203.0.113.7 via https://evil.example/x", src) == \
        ["203.0.113.7", "CVE-2021-44228", "evil.example"]


def test_summary_problems_catch_new_and_dropped_numbers():
    draft = "The assessment found 8 issues: 1 critical and 3 high."
    assert guard.summary_problems("Eight issues were found: one critical and three high.", draft, "") == []
    assert guard.summary_problems("17 issues, 1 critical and 3 high, out of 8 checks.", draft, "")[0].startswith("new numbers")
    assert any(p.startswith("numbers left out") for p in guard.summary_problems("1 critical issue.", draft, ""))


# ------------------------------------------------------------------ the four features

def test_writeup_with_an_invented_cve_falls_back_for_that_part():
    out = AN.enrich_finding(_finding(), Fake({
        "description": "This is CVE-2021-44228 in the search handler.",
        "impact": "An attacker can read the product database through the search box.",
        "remediation": [{"label": "Immediate", "text": "Use parameterised queries."},
                        {"label": "Strategic", "text": "Follow https://made-up.example/guide."}]}))
    assert "CVE-2021-44228" not in out["description"]          # built-in text instead
    assert out["impact"].startswith("An attacker can read")     # clean part kept
    assert out["remediation"] == [("Immediate", "Use parameterised queries.")]
    assert out["ai"] is True


def test_confirmed_finding_is_never_turned_into_a_false_positive():
    out = AN.verify_finding(_finding(status="validated"), Fake(
        {"is_false_positive": True, "confidence": 0.2, "rationale": "The error text looks generic."}))
    assert out["is_false_positive"] is False and out["confidence"] >= 0.9
    assert "not applied" in out["rationale"]


def test_verdict_reasoning_from_something_not_in_the_evidence_is_not_used():
    out = AN.verify_finding(_finding(), Fake(
        {"is_false_positive": True, "confidence": 0.1, "rationale": "Patched by CVE-2019-0001 upstream."}))
    assert out["ai"] is False and out["is_false_positive"] is False


def test_chain_severity_and_narrative_are_checked():
    fs = [_finding(), _finding("Reflected XSS in parameter 'q'", Severity.HIGH)]
    out = AN.correlate_chains(fs, Fake([{"name": "Data theft", "severity": "catastrophic", "refs": ["F1", "F2"],
                                         "narrative": "Chain CVE-2023-1234 with the XSS to dump data."}]))
    assert out[0]["severity"] == "critical" and out[0]["narrative"] == ""
    assert out[0]["steps"] == [f.title for f in fs]


def test_summary_that_changes_the_facts_keeps_the_draft():
    draft = "The assessment found 8 issues: 1 critical and 3 high."
    assert AN.executive_narrative(draft, "", Fake("The team found 12 issues, 1 critical.")) == draft
    assert AN.executive_narrative(draft, "", Fake("One critical issue.")) == draft       # counts dropped
    good = "Eight issues were found, 1 critical and 3 high; fix the critical one first."
    assert AN.executive_narrative(draft, "", Fake(good)) == good


def test_copilot_does_not_pass_on_an_invented_identifier():
    ctx = "F-001 [critical] SQL injection (error-based) in parameter 'q' @ /search?q"
    out = AN.ask("What is the CVE for the SQL injection?", ctx, Fake("It is CVE-2022-22965."))
    assert "isn't in this engagement's data" in out["answer"] and out["withheld"] == ["CVE-2022-22965"]
    ok = AN.ask("What should be fixed first?", ctx, Fake("Fix F-001, the SQL injection in /search, first."))
    assert ok["answer"].startswith("Fix F-001") and "withheld" not in ok


def test_a_false_positive_call_that_contradicts_itself_is_not_used():
    # seen live: "insufficient to determine ... is_false_positive: true, confidence (that it is REAL): 0.9"
    hsts = _finding("Missing security header: HSTS (Strict-Transport-Security)", Severity.LOW)
    v = AN.verify_finding(hsts, Fake({"is_false_positive": True, "confidence": 0.9,
                                      "rationale": "The absence of this header alone is not definitive."}))
    assert v["is_false_positive"] is False and "contradicted itself" in v["rationale"] and "90%" in v["rationale"]
    v = AN.verify_finding(hsts, Fake({"is_false_positive": True, "confidence": 0.2,
                                      "rationale": "The evidence provided is insufficient to determine if this is real."}))
    assert v["is_false_positive"] is False and "wasn't enough to decide" in v["rationale"]
    # a consistent call still goes through
    v = AN.verify_finding(hsts, Fake({"is_false_positive": True, "confidence": 0.2,
                                      "rationale": "The response shown is a redirect, so the header check does not apply."}))
    assert v["is_false_positive"] is True and v["confidence"] == 0.2


def test_a_dropped_zero_does_not_throw_away_the_summary():
    draft = "8 findings: 1 critical, 3 high; 0 exploited."
    assert guard.summary_problems("Eight findings, one critical and three high.", draft, "") == []
    assert guard.summary_problems("Eight findings, one critical.", draft, "") == \
        ["numbers left out: 3", "severity counts left out: 3 high"]


def test_a_host_at_the_end_of_a_clause_is_not_called_invented():
    # seen live: "...at the web endpoint https://shop.example.test, which poses..." was rejected
    src = "web:https://shop.example.test"
    assert guard.invented("The endpoint https://shop.example.test, which is public.", src) == []
    assert guard.invented("See https://evil.example; it is not ours.", src) == ["evil.example"]


def test_summary_must_keep_each_severity_count():
    draft = "8 findings. By severity: 1 critical, 3 high, 2 medium, 2 low."
    ok = "Eight findings: one critical, three high, two medium and two low-severity issues."
    assert guard.summary_problems(ok, draft, "") == []
    # seen live: "1 critical, 3 high, and 2 medium" -- the "2 low" is gone, yet every number still appears
    assert guard.summary_problems("8 findings: 1 critical, 3 high, and 2 medium.", draft, "") == \
        ["severity counts left out: 2 low"]
    assert guard.summary_problems("8 findings: 3 critical, 1 high, 2 medium, 2 low.", draft, "") == \
        ["severity counts not in the draft: 1 high, 3 critical", "severity counts left out: 1 critical, 3 high"]


def test_summary_draft_does_not_call_an_unscored_finding_risk_0():
    # seen in the live run: "(critical, risk 0)" for a validated SQL injection whose score was never computed
    from pentestiq.models import Engagement
    from pentestiq.reporting.narrative import build_narrative
    from pentestiq.reporting.stats import compute_stats
    f = _finding()
    eng = Engagement(name="Shop review", assets=[f.asset], findings=[f])
    assert "(critical) on" in build_narrative(eng, compute_stats(eng))
    f.risk_score = 87.4
    assert "(critical, risk 87) on" in build_narrative(eng, compute_stats(eng))
