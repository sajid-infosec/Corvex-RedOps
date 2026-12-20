"""Regression tests for the Web-DAST tuning v1.0.0.

Each test locks in one false-positive fix or coverage gap closed in this
release, exercised directly against the real detector / sampler code (no
network, no benchmark app needed). If a future change reintroduces a
regression these fail fast.

Covered:
  * NoSQLi error-based no longer fires when the app merely echoes the
    attacker's operator tokens (payloads.py: operator signs removed;
    detectors.py: reflection guard).
  * A genuine Mongo engine error is still detected.
  * Reflected-XSS is suppressed in non-HTML (JSON) responses and still
    fires in an HTML context (detectors.py: content-type guard).
  * The site-wide URL sampler spreads across path segments so a late
    administrative route is still covered on a large templated site
    (page_sweep.py: API pages first, then a round-robin across the site's sections).
  * The _is_reflection / _is_htmlish helpers behave as specified.
"""
from __future__ import annotations

import pytest

from pentestiq.fuzzing import detectors as D
from pentestiq.fuzzing import payloads as P


# --------------------------------------------------------------------------- #
# minimal fakes matching the probe(send, point, baseline, ctx) contract
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, text="", status=200, content_type="text/html"):
        self.status = status
        self.text = text
        self.headers = {"content-type": content_type}

    def header(self, k):
        return self.headers.get(k.lower())


class _Point:
    param = "q"
    url = "http://t/search?q=1"
    headers = {}
    method = "GET"
    location = "query"


def _sender(fn):
    """Wrap a text/ctype function of the payload into a send() callable."""
    return lambda payload: fn(payload)


# --------------------------------------------------------------------------- #
# NoSQLi: echo must not be flagged, real error must be
# --------------------------------------------------------------------------- #
def test_nosqli_no_fp_when_app_echoes_operator_tokens():
    # the app reflects the operator payload verbatim but raises no DB error —
    # this used to match the $gt/$ne/$where "signs" and fire on every page.
    def reply(payload):
        return _Resp(text=f"<html><body>You searched for: {payload}</body></html>")

    out = D.NoSqliDetector().probe(_sender(reply), _Point(), _Resp("baseline"), ctx=None)
    assert out is None, f"NoSQLi false-positive on payload echo: {out}"


def test_nosqli_detects_real_mongo_error():
    def reply(payload):
        return _Resp(text="MongoError: unknown operator in expression ($where)")

    out = D.NoSqliDetector().probe(_sender(reply), _Point(), _Resp("ok baseline"), ctx=None)
    assert out is not None
    assert "nosql" in out["class"].lower()


# --------------------------------------------------------------------------- #
# Reflected XSS: content-type guard
# --------------------------------------------------------------------------- #
def test_xss_suppressed_in_json_response():
    # marker is generated inside probe; echo the whole payload back as JSON.
    def reply(payload):
        return _Resp(text='{"q": "%s"}' % payload, content_type="application/json")

    out = D.XssReflectedDetector().probe(_sender(reply), _Point(), _Resp("{}"), ctx=None)
    assert out is None, f"XSS false-positive in JSON body: {out}"


def test_xss_fires_in_html_response():
    def reply(payload):
        return _Resp(text="<html>%s</html>" % payload, content_type="text/html")

    out = D.XssReflectedDetector().probe(_sender(reply), _Point(), _Resp("<html></html>"), ctx=None)
    assert out is not None
    assert "xss" in out["class"].lower()


# --------------------------------------------------------------------------- #
# the crawled-page sweep reaches late / under-represented routes
# --------------------------------------------------------------------------- #
class _Ctx:
    def __init__(self, base, urls):
        self.base_url = base
        self.extra = {"discovered_urls": urls}


def test_sweep_covers_late_admin_route_on_large_site():
    from pentestiq.checks.page_sweep import SWEEP_PAGES, _candidates
    base = "http://t"
    urls = [f"http://t/blog/post-{i}" for i in range(200)] + ["http://t/admin"]
    picked = _candidates(_Ctx(base, urls), SWEEP_PAGES)[:SWEEP_PAGES]
    assert "http://t/admin" in picked, picked
    assert len(picked) <= SWEEP_PAGES


def test_sweep_keeps_room_for_pages_when_there_are_many_apis():
    from pentestiq.checks.page_sweep import _candidates
    urls = [f"http://t/api/r{i}" for i in range(40)] + ["http://t/login", "http://t/debug"]
    picked = _candidates(_Ctx("http://t", urls), 10)[:10]
    assert "http://t/login" in picked and "http://t/debug" in picked
    assert sum(u.startswith("http://t/api/") for u in picked) == 8


def test_sweep_is_deterministic_and_dedupes_by_path():
    from pentestiq.checks.page_sweep import _candidates
    urls = ["http://t/a?x=1", "http://t/a?x=2", "http://t/b"]
    a = _candidates(_Ctx("http://t", list(urls)), 10)
    assert a == _candidates(_Ctx("http://t", list(urls)), 10)
    assert sorted({u.split("?")[0] for u in a}) == ["http://t/a", "http://t/b"]


# --------------------------------------------------------------------------- #
# helper behaviour
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,payload,expected", [
    ("you searched for {$gt: ''}", "{$gt: ''}", None),                 # the echo alone is not an error
    ("MongoError: bad query", "{$gt: ''}", "MongoError"),              # real engine error text
    ("unknown operator: $foo", "[$ne]", r"unknown operator: \$\w+"),
])
def test_error_sign_ignores_the_echo(text, payload, expected):
    hit = D._error_sign(P.NOSQLI_ERROR_SIGNS, text, payload)
    assert (hit[0] if hit else None) == expected


@pytest.mark.parametrize("ct,expected", [
    ("text/html; charset=utf-8", True),
    ("application/xhtml+xml", True),
    ("application/json", False),
    ("text/plain", False),
    ("", True),   # unknown -> conservative
])
def test_is_htmlish(ct, expected):
    assert D._is_htmlish(_Resp(content_type=ct)) is expected


def test_nosqli_operator_tokens_not_in_error_signs():
    # the fix: operator tokens must not be treated as error signatures.
    joined = " ".join(P.NOSQLI_ERROR_SIGNS)
    for tok in ("$gt", "$ne", "$where"):
        assert tok not in joined, f"operator token {tok} back in NOSQLI_ERROR_SIGNS"
