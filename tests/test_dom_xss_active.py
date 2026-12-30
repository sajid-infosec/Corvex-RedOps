"""Active DOM-XSS confirmation check.

NON-LIVE tests (default; must pass without a browser): canary generation, candidate
selection from ctx, mapping a fake browser result -> finding, the graceful-degrade
path when the browser is absent, and the payload-safety invariant. A single
``@pytest.mark.live`` test does a real end-to-end confirmation against a crafted
vulnerable local page; it is deselected by ``-m 'not live'`` and skips when no runnable
browser is present (same posture as the SPA-crawler live test).
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pentestiq.models import Asset, AssetType
from pentestiq.checks.base import HttpClient, Response, CheckContext
from pentestiq.checks.dom_xss import DomXssSourceSinkCheck
from pentestiq.checks import dom_xss_active as mod
from pentestiq.checks.dom_xss_active import (
    DomXssActiveConfirmCheck, DomXssCandidate, ProbeResult, make_canary, canary_url,
)

BASE = "http://target"
SAME = "http://target/account"          # same origin as BASE
OFF = "http://evil.test/account"        # different origin


# --------------------------------------------------------------------------- fakes
class FakeHttp(HttpClient):
    """Serves per-URL HTML pages and per-suffix linked scripts; read-only."""

    def __init__(self, pages=None, scripts=None, raise_on=None):
        self.pages = pages or {}        # URL (slash-insensitive) -> html
        self.scripts = scripts or {}    # path suffix (endswith) -> js body
        self.raise_on = raise_on

    def request(self, method, url, headers=None, data=None):
        if self.raise_on and self.raise_on in url:
            raise OSError("boom")
        for suffix, body in self.scripts.items():
            if url.endswith(suffix):
                return Response(status=200, headers={}, text=body, elapsed_ms=1.0, url=url)
        key = url.rstrip("/")
        for k, body in self.pages.items():
            if key == k.rstrip("/"):
                return Response(status=200, headers={}, text=body, elapsed_ms=1.0, url=url)
        return Response(status=404, headers={}, text="", elapsed_ms=1.0, url=url)


class FakeProber:
    """Injectable stand-in for the headless browser. Records what it was asked to
    probe and returns a canary-fired / not-fired result for each candidate."""

    def __init__(self, fire=True, raises=False):
        self.fire = fire
        self.raises = raises
        self.seen = None

    def run(self, candidates):
        self.seen = list(candidates)
        if self.raises:
            raise RuntimeError("headless browser unavailable")
        return [ProbeResult(candidate=c, fired=self.fire,
                            token=c.token if self.fire else None, url=canary_url(c))
                for c in candidates]


def _page(body_js):
    return f"<html><body><div id=x></div><script>{body_js}</script></body></html>"


def _ctx(pages=None, scripts=None, raise_on=None, extra=None,
         allow_active=True, asset_type=AssetType.WEB, base_url=BASE):
    return CheckContext(
        asset=Asset(type=asset_type, identifier=BASE, metadata={}),
        base_url=base_url, http=FakeHttp(pages, scripts, raise_on),
        identities=[], allow_active=allow_active, extra=extra or {})


def _sev(f):
    return str(getattr(f.severity, "name", f.severity)).upper()


def _conf(f):
    return str(getattr(f.confidence, "name", f.confidence)).upper()


# --------------------------------------------------------------- canary generation
def test_dom_xss_active_make_canary_token_is_unique():
    tokens = {make_canary()[0] for _ in range(50)}
    assert len(tokens) == 50                       # unique per call
    assert all(t.startswith("cxdx_") for t in tokens)


def test_dom_xss_active_payload_is_a_benign_marker_only():
    token, payload = make_canary()
    # breaks out of an attribute and fires the canary hook with the unique token
    assert payload.startswith('">')
    assert f"onerror=__corvex_canary('{token}')" in payload
    # the ONLY effect is the single canary call — nothing destructive / exfiltrating
    assert payload.count("__corvex_canary") == 1
    low = payload.lower()
    for forbidden in ("document.cookie", "fetch(", "eval(", "location=", "location.href",
                      "window.open", "xmlhttprequest", "http://", "https://",
                      "document.write", "localstorage", "import("):
        assert forbidden not in low, f"payload must not contain {forbidden!r}"


def test_dom_xss_active_canary_url_places_encoded_payload_in_source():
    from urllib.parse import quote
    _, payload = make_canary()
    hc = DomXssCandidate(page_url=BASE, source="hash", token="t", payload=payload)
    hu = canary_url(hc)
    assert hu.startswith(BASE + "#") and quote(payload, safe="") in hu
    assert "<img" not in hu                         # payload is encoded, not raw in the URL

    qc = DomXssCandidate(page_url=BASE, source="query", token="t", payload=payload)
    qu = canary_url(qc)
    assert "cxdx=" in qu and "#" not in qu and quote(payload, safe="") in qu


# --------------------------------------------------------------- candidate selection
def test_dom_xss_active_candidate_hash_source_inline():
    cands = DomXssActiveConfirmCheck().candidates(
        _ctx(pages={BASE: _page("document.getElementById('x').innerHTML = location.hash;")}))
    assert len(cands) == 1
    assert cands[0].page_url == BASE and cands[0].source == "hash"


def test_dom_xss_active_candidate_query_source_inline():
    cands = DomXssActiveConfirmCheck().candidates(
        _ctx(pages={BASE: _page("el.innerHTML = location.search;")}))
    assert len(cands) == 1 and cands[0].source == "query"


def test_dom_xss_active_candidate_from_linked_js():
    cands = DomXssActiveConfirmCheck().candidates(_ctx(
        pages={BASE: '<html><body><script src="/app.js"></script></body></html>'},
        scripts={"/app.js": "node.innerHTML = location.hash;"}))
    assert len(cands) == 1 and cands[0].source == "hash"


def test_dom_xss_active_no_candidate_without_sink():
    # source present, no sink -> not a candidate
    assert DomXssActiveConfirmCheck().candidates(
        _ctx(pages={BASE: _page("var h = location.hash; console.log(h);")})) == []


def test_dom_xss_active_no_candidate_without_url_source():
    # a sink but only a non-URL source (window.name) -> not drivable from the URL
    assert DomXssActiveConfirmCheck().candidates(
        _ctx(pages={BASE: _page("el.innerHTML = window.name;")})) == []


def test_dom_xss_active_candidates_same_origin_only_from_discovered_urls():
    cands = DomXssActiveConfirmCheck().candidates(_ctx(
        pages={BASE: _page("noop();"),                                   # base: not vulnerable
               SAME: _page("el.innerHTML = location.hash;"),             # same-origin: vulnerable
               OFF: _page("el.innerHTML = location.hash;")},             # off-origin: excluded
        extra={"discovered_urls": [SAME, OFF]}))
    assert [c.page_url for c in cands] == [SAME]     # OFF filtered out, BASE not vulnerable


def test_dom_xss_active_graceful_when_page_fetch_errors():
    assert DomXssActiveConfirmCheck().candidates(_ctx(pages={BASE: _page("x")}, raise_on=BASE)) == []


# --------------------------------------------------- result -> finding mapping (fakes)
def test_dom_xss_active_fired_canary_maps_to_confirmed_high():
    fake = FakeProber(fire=True)
    f = DomXssActiveConfirmCheck(prober=fake).run(
        _ctx(pages={BASE: _page("el.innerHTML = location.hash;")}))
    assert len(f) == 1
    finding = f[0]
    assert _sev(finding) == "HIGH" and _conf(finding) == "HIGH"
    assert finding.category == "A03:2021"
    # proof: the exact payload is carried in the evidence, and it executed
    assert "payload:" in finding.evidence[0].description
    assert fake.seen[0].payload in finding.evidence[0].description
    assert "executed" in finding.evidence[0].description.lower()
    # recorded as a safe, successful confirmation
    assert str(getattr(finding.status, "name", finding.status)).upper() == "VALIDATED"
    assert finding.validation.result.value == "confirmed"
    assert finding.validation.method.value == "safe"


def test_dom_xss_active_not_fired_emits_nothing():
    f = DomXssActiveConfirmCheck(prober=FakeProber(fire=False)).run(
        _ctx(pages={BASE: _page("el.innerHTML = location.hash;")}))
    assert f == []                                   # passive suspected finding stands


def test_dom_xss_active_confirmed_location_distinct_from_passive():
    # same vulnerable page, direct flow -> passive reports MEDIUM; active confirms HIGH.
    page = _page("document.getElementById('x').innerHTML = location.hash;")
    passive = DomXssSourceSinkCheck().run(_ctx(pages={BASE: page}, allow_active=False))
    active = DomXssActiveConfirmCheck(prober=FakeProber(fire=True)).run(_ctx(pages={BASE: page}))
    assert len(passive) == 1 and len(active) == 1
    # distinct location AND distinct dedup key -> the confirmed finding never collapses
    # into the passive suspected one
    assert active[0].location != passive[0].location
    assert active[0].dedup_key != passive[0].dedup_key


def test_dom_xss_active_does_not_probe_when_no_candidates():
    fake = FakeProber(fire=True)
    out = DomXssActiveConfirmCheck(prober=fake).run(_ctx(pages={BASE: _page("noop();")}))
    assert out == [] and fake.seen is None           # prober never invoked without candidates


# ----------------------------------------------------------------- graceful degrade
def test_dom_xss_active_degrade_when_browser_launch_raises():
    # a prober whose run() raises (missing/broken browser) -> clean no-op, no crash
    out = DomXssActiveConfirmCheck(prober=FakeProber(raises=True)).run(
        _ctx(pages={BASE: _page("el.innerHTML = location.hash;")}))
    assert out == []


def test_dom_xss_active_applicable_false_without_browser_stack(monkeypatch):
    monkeypatch.setattr(mod, "_browser_stack_ready", lambda: False)
    assert not DomXssActiveConfirmCheck().applicable(_ctx(pages={BASE: _page("x")}))


def test_dom_xss_active_applicable_true_with_browser_stack(monkeypatch):
    monkeypatch.setattr(mod, "_browser_stack_ready", lambda: True)
    assert DomXssActiveConfirmCheck().applicable(_ctx(pages={BASE: _page("x")}))


def test_dom_xss_active_applicable_false_when_not_active(monkeypatch):
    monkeypatch.setattr(mod, "_browser_stack_ready", lambda: True)
    assert not DomXssActiveConfirmCheck().applicable(
        _ctx(pages={BASE: _page("x")}, allow_active=False))


def test_dom_xss_active_applicable_false_for_api_asset(monkeypatch):
    monkeypatch.setattr(mod, "_browser_stack_ready", lambda: True)
    assert not DomXssActiveConfirmCheck().applicable(
        _ctx(pages={BASE: _page("x")}, asset_type=AssetType.API))


# --------------------------------------------------------------------------- LIVE
def _can_launch_browser() -> bool:
    """A real, runnable browser binary is present (not just the client module)."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as pw:
            b = pw.chromium.launch(headless=True, timeout=8000,
                                   args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            b.close()
        return True
    except Exception:
        return False


_VULN_PAGE = (b"<html><body><div id=app></div><script>"
              b"try{document.getElementById('app').innerHTML="
              b"decodeURIComponent(location.hash.slice(1));}catch(e){}"
              b"</script></body></html>")


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(_VULN_PAGE)


@pytest.fixture
def vuln_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


@pytest.mark.live
def test_live_dom_xss_active_confirms_on_vulnerable_fixture(vuln_server, monkeypatch):
    # real end-to-end confirmation against a crafted location.hash -> innerHTML sink.
    monkeypatch.setenv("CORVEX_SPA_CRAWL", "1")      # the browser stack is enabled for this test
    if not _can_launch_browser():
        pytest.skip("headless browser client present but no runnable browser binary in this env")
    from pentestiq.checks.base import RealHttpClient
    ctx = CheckContext(
        asset=Asset(type=AssetType.WEB, identifier=vuln_server, metadata={}),
        base_url=vuln_server, http=RealHttpClient(timeout=10),
        identities=[], allow_active=True, extra={})
    check = DomXssActiveConfirmCheck()               # no injected prober -> real browser
    assert check.applicable(ctx)
    findings = check.run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert str(getattr(f.severity, "name", f.severity)).upper() == "HIGH"
    assert f.category == "A03:2021"
    assert f.validation.result.value == "confirmed"
