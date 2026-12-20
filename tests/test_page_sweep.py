"""Response checks on crawled pages, not only the start page (decided 2 Dec 2026).

In the end-to-end check (browser -> capture -> active scan from the capture) the scan missed
an API that reflects any origin with credentials, the cloud key in that API's response and a
stack trace on an error page: the CORS, error-page and secrets checks only looked at the start
page. A bounded set of crawled pages is now fetched once per run and shared by those checks.
"""
from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.config_checks import CorsCheck, ErrorHandlingCheck
from pentestiq.checks.engine import build_context
from pentestiq.checks.page_sweep import SWEEP_PAGES, SWEEP_PAGES_DEEP, ResponseSecretsCheck, swept_pages
from pentestiq.checks.web_passive import InfoDisclosureCheck
from pentestiq.models import Asset, AssetType

# made-up keys, built at run time so repository secret scanning doesn't take them for real ones
AWS_ID = "AKIA" + "Z7QXJ3M4N5P6R2TX"
AWS_SECRET = "u7Vb3kR9pQ2sT5wX" + "8yZ1aC4dF6gH0jK3lM5nP7qR"
TRACE = 'Traceback (most recent call last):\n  File "/srv/app.py", line 9, in debug\nKeyError: \'missing\''


def _route(method, url, headers):
    path = urlsplit(url).path
    origin = (headers or {}).get("Origin")
    if path == "/":
        return 200, {"content-type": "text/html"}, "<html><title>Shop</title><a href='/about'>About</a></html>"
    if path == "/about":
        return 200, {"content-type": "text/html"}, "<html>about us</html>"
    if path == "/api/profile":
        h = {"content-type": "application/json"}
        if origin:
            h.update({"access-control-allow-origin": origin, "access-control-allow-credentials": "true"})
        return 200, h, json.dumps({"user": "alice", "aws_access_key_id": AWS_ID, "aws_secret_access_key": AWS_SECRET})
    if path == "/debug":
        return 500, {"content-type": "text/html"}, "<pre>" + TRACE + "</pre>"
    if path == "/docs/errors":
        # a docs page that mentions a server path: not an error page, not a leak
        return 200, {"content-type": "text/html"}, "<p>Logs live in /var/log/app/server.py:10 style lines</p>"
    if path == "/example":
        return 200, {"content-type": "text/html"}, "<p>AKIAIOSFODNN7EXAMPLE</p>"
    return 404, {"content-type": "text/html"}, "not found"


class Site(HttpClient):
    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, data=None):
        self.calls.append((method, url, dict(headers or {})))
        status, h, text = _route(method, url, headers)
        return Response(status=status, headers=h, text=text, elapsed_ms=1, url=url)


def _ctx(urls, http=None, **meta):
    asset = Asset(type=AssetType.WEB, identifier="http://shop.test/",
                  metadata={"discovered_urls": urls, **meta})
    return build_context(asset, http=http or Site())


CRAWLED = ["http://shop.test/", "http://shop.test/about", "http://shop.test/api/profile?token=t1",
           "http://shop.test/debug", "http://shop.test/static/app.js", "http://other.test/api/x"]


# ------------------------------------------------------------------ the sweep

def test_sweep_picks_same_site_pages_api_first_and_fetches_once():
    site = Site()
    ctx = _ctx(CRAWLED + ["http://shop.test/api/profile?token=t2"], http=site)
    first = [u for u, _ in swept_pages(ctx)]
    assert first == ["http://shop.test/api/profile?token=t1", "http://shop.test/about",
                     "http://shop.test/debug"]          # API first, then crawl order; one per path; no static/other site
    n = len(site.calls)
    assert [u for u, _ in swept_pages(ctx)] == first and len(site.calls) == n   # cached for the run


def test_sweep_is_bounded():
    urls = [f"http://shop.test/p{i}" for i in range(60)]
    assert len(swept_pages(_ctx(urls))) == SWEEP_PAGES
    assert len(swept_pages(_ctx(urls, crawl_max_pages=120))) == SWEEP_PAGES_DEEP   # thorough run


# ------------------------------------------------------------------ the checks

def test_cors_on_an_api_page_is_found():
    found = CorsCheck().run(_ctx(CRAWLED))
    assert len(found) == 1
    f = found[0]
    assert f.severity.value == "high" and f.rule_id == "cors:arbitrary-origin"
    assert f.evidence[0].ref == "http://shop.test/api/profile?token=t1"


def test_cors_not_reported_when_the_api_has_no_policy():
    class NoCors(Site):
        def request(self, method, url, headers=None, data=None):
            r = super().request(method, url, headers, data)
            r.headers.pop("access-control-allow-origin", None)
            return r
    assert CorsCheck().run(_ctx(CRAWLED, http=NoCors())) == []


def test_error_page_with_a_stack_trace_is_found():
    found = ErrorHandlingCheck().run(_ctx(CRAWLED))
    assert [(f.title, f.location) for f in found] == [("Error page leaks Python traceback", "/debug")]


def test_docs_page_mentioning_a_path_is_not_an_error_page():
    assert ErrorHandlingCheck().run(_ctx(["http://shop.test/docs/errors"])) == []


def test_secret_in_an_api_response_is_found_and_redacted():
    found = ResponseSecretsCheck().run(_ctx(CRAWLED))
    titles = sorted(f.title for f in found)
    assert titles == ["Secret exposed in a response (AWS access key ID)",
                      "Secret exposed in a response (AWS secret access key)"]
    dumped = json.dumps([f.model_dump(mode="json") for f in found])
    assert AWS_ID not in dumped and AWS_SECRET not in dumped      # never re-exposed in the report
    assert all(f.location == "/api/profile" for f in found)


def test_documented_example_key_is_not_a_finding():
    assert ResponseSecretsCheck().run(_ctx(["http://shop.test/example"])) == []


def test_private_key_on_a_crawled_page_is_found():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"

    class Leaky(Site):
        def request(self, method, url, headers=None, data=None):
            if urlsplit(url).path == "/backup/notes":
                return Response(status=200, headers={"content-type": "text/plain"}, text=key, elapsed_ms=1, url=url)
            return super().request(method, url, headers, data)
    found = InfoDisclosureCheck().run(_ctx(["http://shop.test/backup/notes"], http=Leaky()))
    pk = [f for f in found if f.title == "Private key disclosed"]
    assert len(pk) == 1 and pk[0].evidence[0].ref == "http://shop.test/backup/notes"


# ------------------------------------------------------------------ end to end

class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        status, h, text = _route("GET", "http://x" + self.path, {"Origin": self.headers.get("Origin")}
                                 if self.headers.get("Origin") else {})
        b = text.encode()
        self.send_response(status)
        for k, v in h.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture
def shop():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_web_scan_from_seeds_reports_what_the_pages_leak(shop):
    """No page links to the API or the error page; the seeds (e.g. from a capture) do."""
    from pentestiq.modules.web import WebModule
    asset = Asset(type=AssetType.WEB, identifier=shop + "/", metadata={
        "spa_crawl": False, "allow_active": False,
        "seed_urls": [shop + "/api/profile?token=t1", shop + "/debug"]})
    ctx = SimpleNamespace(asset=asset, extra={}, rate_limiter=None, logger=logging.getLogger("t"),
                          control=None, note=lambda n: None)
    mod = WebModule()
    mod.discover(ctx)
    titles = {f.title for f in mod._native_checks(ctx)}
    assert "CORS reflects arbitrary external origin with credentials (cross-origin data theft)" in titles
    assert "Error page leaks Python traceback" in titles
    assert "Secret exposed in a response (AWS access key ID)" in titles
