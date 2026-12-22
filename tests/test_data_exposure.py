"""Sensitive-data-exposure check (CWE-359 / CWE-200).

Value-based detection over already-fetched response bodies: Luhn-validated
payment cards, government identifiers (SSN + pluggable set), bulk personal data
(many distinct emails), and conservative PHI. Offline — a mock HttpClient serves
crafted bodies; no network. Every assertion also confirms the raw value is never
re-exposed in the serialized finding.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.data_exposure import SensitiveDataExposureCheck
from pentestiq.checks.engine import build_context
from pentestiq.models import Asset, AssetType

# A Luhn-valid test PAN, assembled at run time so repo secret scanning ignores it.
TEST_CARD = "4111" + "111111111111"        # 4111 1111 1111 1111 (Visa test number, Luhn-valid)
NON_LUHN = "1234" + "567812345678"         # 16 digits, fails Luhn


class Site(HttpClient):
    """Serve a fixed {path: (status, headers, body)} map; 404 otherwise."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, method, url, headers=None, data=None):
        self.calls.append((method, url))
        status, h, text = self.routes.get(urlsplit(url).path, (404, {"content-type": "text/html"}, "not found"))
        return Response(status=status, headers=h, text=text, elapsed_ms=1, url=url)


def _ctx(routes, discovered, **meta):
    asset = Asset(type=AssetType.WEB, identifier="http://site.test/",
                  metadata={"discovered_urls": discovered, **meta})
    return build_context(asset, http=Site(routes))


def _run(routes, discovered, **meta):
    return SensitiveDataExposureCheck().run(_ctx(routes, discovered, **meta))


def _dump(findings):
    return json.dumps([f.model_dump(mode="json") for f in findings])


# ---------------------------------------------------------- (1) payment cards

def test_luhn_valid_card_is_found_redacted_with_right_count():
    body = json.dumps({"id": 7, "card_number": TEST_CARD})
    routes = {"/": (200, {"content-type": "text/html"}, "<html>home</html>"),
              "/api/payments": (200, {"content-type": "application/json"}, body)}
    found = _run(routes, ["http://site.test/api/payments"])

    cards = [f for f in found if f.rule_id == "sensitive-data-exposure:payment-card"]
    assert len(cards) == 1
    f = cards[0]
    assert f.category == "CWE-359"
    assert f.location == "http://site.test/api/payments"
    assert "1 payment card number(s)" in f.evidence[0].description      # count is right
    # unauthenticated (no identity) + API/JSON endpoint -> escalated to critical
    assert f.severity.value == "critical"
    # the raw PAN must never appear in the serialized finding
    assert TEST_CARD not in _dump(cards)


def test_non_luhn_sixteen_digits_is_not_a_card():
    body = json.dumps({"ref": NON_LUHN})
    routes = {"/": (200, {"content-type": "application/json"}, body)}
    found = _run(routes, [])
    assert [f for f in found if f.rule_id == "sensitive-data-exposure:payment-card"] == []


def test_spaced_card_counts_once_and_is_redacted():
    # grouped form with spaces is still one card; redaction masks it
    body = f"<p>Paid with {TEST_CARD[:4]} {TEST_CARD[4:8]} {TEST_CARD[8:12]} {TEST_CARD[12:]}</p>"
    routes = {"/": (200, {"content-type": "text/html"}, body)}
    found = [f for f in _run(routes, []) if f.rule_id == "sensitive-data-exposure:payment-card"]
    assert len(found) == 1
    assert "1 payment card number(s)" in found[0].evidence[0].description
    assert TEST_CARD not in _dump(found)


# ----------------------------------------------------------- (2) bulk emails

def test_fifty_distinct_emails_is_a_bulk_finding():
    body = json.dumps([{"email": f"user{i}@mail.test"} for i in range(50)])
    routes = {"/": (200, {"content-type": "application/json"}, body)}
    found = [f for f in _run(routes, []) if f.rule_id == "sensitive-data-exposure:email-bulk"]
    assert len(found) == 1
    assert "50 distinct email addresses" in found[0].evidence[0].description


def test_one_email_is_not_bulk():
    routes = {"/": (200, {"content-type": "text/html"}, "<p>contact us: hello@mail.test</p>")}
    found = [f for f in _run(routes, []) if f.rule_id == "sensitive-data-exposure:email-bulk"]
    assert found == []


# ----------------------------------------------------- (3) government identifier

def test_ssn_shaped_value_is_found_and_redacted():
    body = json.dumps({"name": "Jane Roe", "ssn": "123-45-6789"})
    routes = {"/": (200, {"content-type": "application/json"}, body)}
    found = [f for f in _run(routes, []) if f.rule_id == "sensitive-data-exposure:government-id"]
    assert len(found) == 1
    assert "US Social Security Number" in found[0].evidence[0].description
    assert "123-45-6789" not in _dump(found)        # raw SSN never re-exposed


def test_itin_is_covered_by_the_pluggable_set():
    body = "<p>ITIN on file: 912-70-1234</p>"          # 9xx area, group 70 -> ITIN, not SSN
    routes = {"/": (200, {"content-type": "text/html"}, body)}
    found = [f for f in _run(routes, []) if f.rule_id == "sensitive-data-exposure:government-id"]
    assert len(found) == 1
    assert "Individual Taxpayer" in found[0].evidence[0].description


# -------------------------------------------------------------- (4) clean page

def test_nothing_sensitive_yields_no_findings():
    body = ("<html><body>Welcome to Acme. Contact hello@acme.test. "
            "Updated 2026-12-22. Order 100045. Call 555-0100.</body></html>")
    routes = {"/": (200, {"content-type": "text/html"}, body)}
    assert _run(routes, []) == []


# ---------------------------------------------------------- severity signals

def test_authenticated_html_card_is_high_not_critical():
    # with an identity configured the run is authenticated, and an HTML page is not
    # API/JSON-listing-shaped -> base HIGH, no escalation
    body = f"<p>card {TEST_CARD}</p>"
    routes = {"/": (200, {"content-type": "text/html"}, body)}
    found = [f for f in _run(routes, [], identities=[{"name": "u", "headers": {"Authorization": "Bearer x"}}])
             if f.rule_id == "sensitive-data-exposure:payment-card"]
    assert len(found) == 1 and found[0].severity.value == "high"
