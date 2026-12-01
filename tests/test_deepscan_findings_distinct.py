"""Distinct Deep Scan issues on one origin stay distinct findings in an engagement.

Finding.dedup_key is asset + category + location. Deep Scan reports many rules in
one class ("config") at one location (the origin); the adapter adds the rule id to
the category so they are not merged into one another.
"""
from __future__ import annotations

from pentestiq.deepscan import deepscan_to_findings
from pentestiq.models.engagement import Engagement


def _raw(rid, title, cwe):
    return {"id": rid, "title": title, "severity": "low", "confidence": "certain",
            "category": "config", "location": "https://app.test", "evidence": "",
            "cwe": cwe, "owasp": "A05:2021"}


def _report(*raws):
    return {"engine": "corvex-deepscan", "scope_hosts": ["app.test"], "findings": list(raws)}


def test_distinct_rules_on_one_origin_are_kept_apart():
    eng = Engagement(name="t")
    eng.add_findings(deepscan_to_findings(_report(
        _raw("missing-hsts", "Strict-Transport-Security not set", "CWE-319"),
        _raw("missing-csp", "Content-Security-Policy not set", "CWE-693"),
        _raw("missing-clickjacking-protection", "No clickjacking protection", "CWE-1021"),
        _raw("missing-xcto", "X-Content-Type-Options: nosniff not set", "CWE-693"),
    ), engagement_id=eng.id))
    titles = sorted(f.title for f in eng.findings)
    assert len(titles) == 4, titles
    hsts = next(f for f in eng.findings if f.title.startswith("Strict"))
    assert "CWE-1021" not in hsts.references          # no references borrowed from other issues


def test_the_same_rule_seen_twice_still_merges():
    eng = Engagement(name="t")
    for _ in range(2):
        eng.add_findings(deepscan_to_findings(_report(
            _raw("missing-hsts", "Strict-Transport-Security not set", "CWE-319")), engagement_id=eng.id))
    assert len(eng.findings) == 1
