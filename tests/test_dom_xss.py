"""Passive DOM-XSS source→sink check — crafted pages/scripts, injectable HTTP."""
from __future__ import annotations

from pentestiq.models import Asset, AssetType
from pentestiq.checks.base import HttpClient, Response, CheckContext
from pentestiq.checks.dom_xss import DomXssSourceSinkCheck

BASE = "http://target"


class FakeHttp(HttpClient):
    def __init__(self, page="", scripts=None, raise_on=None):
        self.page = page                      # body served for the base URL
        self.scripts = scripts or {}          # path-suffix -> body (matched by endswith)
        self.raise_on = raise_on

    def request(self, method, url, headers=None, data=None):
        if self.raise_on and self.raise_on in url:
            raise OSError("boom")
        for suffix, body in self.scripts.items():
            if url.endswith(suffix):
                return Response(status=200, headers={}, text=body, elapsed_ms=1.0, url=url)
        if url.rstrip("/") == BASE:
            return Response(status=200, headers={}, text=self.page, elapsed_ms=1.0, url=url)
        return Response(status=404, headers={}, text="", elapsed_ms=1.0, url=url)


def _ctx(page="", scripts=None, raise_on=None, extra=None):
    return CheckContext(asset=Asset(type=AssetType.WEB, identifier=BASE, metadata={}),
                        base_url=BASE, http=FakeHttp(page, scripts, raise_on),
                        identities=[], allow_active=False, extra=extra or {})


def _page(scripts_html):
    return f"<html><body>{scripts_html}</body></html>"


def _sev(f):
    return str(getattr(f.severity, "name", f.severity)).upper()


def test_direct_flow_inline_script_is_medium():
    f = DomXssSourceSinkCheck().run(_ctx(
        _page("<script>document.getElementById('x').innerHTML = location.hash;</script>")))
    assert len(f) == 1 and f[0].category == "A03:2021" and _sev(f[0]) == "MEDIUM"


def test_direct_flow_linked_js_is_medium():
    f = DomXssSourceSinkCheck().run(_ctx(
        _page('<script src="/app.js"></script>'),
        scripts={"/app.js": "function render(){ el.innerHTML = location.search; }"}))
    assert len(f) == 1 and f[0].location.endswith("/app.js") and _sev(f[0]) == "MEDIUM"


def test_document_write_and_eval_direct():
    f = DomXssSourceSinkCheck().run(_ctx(
        _page("<script>document.write(location.search); eval(location.hash);</script>")))
    assert len(f) == 1 and _sev(f[0]) == "MEDIUM"


def test_cooccurrence_only_is_low():
    # a source and an HTML-write sink both present, but not in one statement
    f = DomXssSourceSinkCheck().run(_ctx(
        _page("<script>var h = location.hash; var s = sanitize(h); box.innerHTML = s;</script>")))
    assert len(f) == 1 and _sev(f[0]) == "LOW"


def test_comparison_not_treated_as_direct_flow():
    # `innerHTML == location.hash` is a comparison, never a write → not MEDIUM
    f = DomXssSourceSinkCheck().run(_ctx(
        _page("<script>if (box.innerHTML == location.hash) { ok(); }</script>")))
    assert all(_sev(x) != "MEDIUM" for x in f)


def test_sink_without_source_is_silent():
    assert DomXssSourceSinkCheck().run(_ctx(_page("<script>box.innerHTML = '<b>hi</b>';</script>"))) == []


def test_source_without_sink_is_silent():
    assert DomXssSourceSinkCheck().run(_ctx(
        _page("<script>var where = location.hash; console.log(where);</script>"))) == []


def test_assets_overlay_linked_js_scanned():
    # a .js from the crawler overlay (ctx.extra assets) is fetched and scanned
    f = DomXssSourceSinkCheck().run(_ctx(
        _page(""), scripts={"/vuln.js": "node.outerHTML = document.referrer;"},
        extra={"assets": ["http://target/vuln.js"]}))
    assert len(f) == 1 and f[0].location.endswith("/vuln.js")


def test_graceful_when_page_fetch_errors():
    assert DomXssSourceSinkCheck().run(_ctx(_page("x"), raise_on=BASE)) == []


def test_not_applicable_for_api_asset():
    ctx = CheckContext(asset=Asset(type=AssetType.API, identifier=BASE, metadata={}),
                       base_url=BASE, http=FakeHttp(), identities=[], allow_active=False)
    assert not DomXssSourceSinkCheck().applicable(ctx)


def test_applicable_for_web_asset():
    assert DomXssSourceSinkCheck().applicable(_ctx(_page("")))
