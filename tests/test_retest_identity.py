"""M-5: a retest keeps a re-found finding's identity (id, ticket link, validated
status), and a dismissed false positive stays dismissed when found again."""
from __future__ import annotations

from pentestiq.models import Asset, AssetType, Finding, FindingStatus, Severity
from pentestiq.workflow.retest import merge_retest


def _f(title="SQLi", loc="/a"):
    return Finding(asset=Asset(type=AssetType.WEB, identifier="https://app.test"), title=title,
                   category="A03:2021", severity=Severity.HIGH, location=loc)


def test_refound_finding_keeps_id_ticket_and_validation():
    old = _f()
    old.ticket = {"system": "jira", "key": "SEC-12", "url": "https://jira.example/SEC-12"}
    old.status = FindingStatus.VALIDATED
    fresh = _f()
    assert fresh.id != old.id
    merged, counts = merge_retest([old], [fresh])
    (m,) = merged
    assert counts["persisting"] == 1
    assert m.id == old.id and m.ticket == old.ticket and m.status is FindingStatus.VALIDATED


def test_false_positive_found_again_stays_dismissed():
    fp = _f("noise", "/x")
    fp.status = FindingStatus.FALSE_POSITIVE
    merged, counts = merge_retest([fp], [_f("noise", "/x")])
    assert counts == {"new": 0, "persisting": 0, "fixed": 0}
    (m,) = merged
    assert m.id == fp.id and m.status is FindingStatus.FALSE_POSITIVE


def test_new_and_fixed_unchanged():
    a, b = _f("A", "/a"), _f("B", "/b")
    merged, counts = merge_retest([a], [b])
    assert counts == {"new": 1, "persisting": 0, "fixed": 1}
    by = {f.title: f for f in merged}
    assert by["A"].status is FindingStatus.REMEDIATED and by["B"].lifecycle == "new"
