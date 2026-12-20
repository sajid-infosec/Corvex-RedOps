"""Web DAST port: CORS variants and cookie flags on crawled pages, not only the start page,
and the benchmark gate (injection precision/recall and site-wide configuration coverage)."""
from __future__ import annotations

import os
import sys
from urllib.parse import urlsplit

from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.config_checks import CorsCheck
from pentestiq.checks.engine import build_context
from pentestiq.checks.web_passive import CookieAuditCheck, CorsVariantsCheck
from pentestiq.models import Asset, AssetType, Engagement, Severity

HOST = "shop.test"


class Site(HttpClient):
    """/ has no CORS policy and sets no cookie; /api/me reflects any origin with credentials;
    /api/partner trusts its own subdomains only; /login sets a session cookie without flags."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, data=None):
        headers = dict(headers or {})
        self.calls.append((urlsplit(url).path, headers.get("Origin")))
        path, origin = urlsplit(url).path or "/", headers.get("Origin")
        h = {"content-type": "text/html"}
        body = "<html>ok</html>"
        if path == "/api/me":
            h = {"content-type": "application/json"}
            if origin:
                h.update({"access-control-allow-origin": origin, "access-control-allow-credentials": "true"})
            body = '{"user":"alice"}'
        elif path == "/api/partner":
            h = {"content-type": "application/json", "vary": "Origin"}
            if origin and urlsplit(origin).hostname and urlsplit(origin).hostname.endswith("." + HOST):
                h["access-control-allow-origin"] = origin
            body = "{}"
        elif path in ("/login", "/account"):
            h["set-cookie"] = "sessionid=abc; Path=/"
        elif path not in ("/", "/about"):
            return Response(status=404, headers=h, text="nf", elapsed_ms=1, url=url)
        return Response(status=200, headers=h, text=body, elapsed_ms=1, url=url)


def _ctx(site, urls):
    asset = Asset(type=AssetType.WEB, identifier=f"http://{HOST}/", metadata={"discovered_urls": urls})
    return build_context(asset, http=site)


URLS = [f"http://{HOST}/{p}" for p in ("about", "api/me", "api/partner", "login", "account")]


def test_cors_on_crawled_pages_with_credentials_is_high():
    found = {f.rule_id: f for f in CorsVariantsCheck().run(_ctx(Site(), URLS))}
    assert set(found) == {"cors:arbitrary-origin", "cors:subdomain-origin"}
    arb = found["cors:arbitrary-origin"]
    assert arb.severity == Severity.HIGH and arb.title.endswith("with credentials")
    assert arb.location == "cors" and [e.ref for e in arb.evidence] == [f"http://{HOST}/api/me"]
    sub = found["cors:subdomain-origin"]
    assert sub.severity == Severity.LOW and not sub.title.endswith("with credentials")
    assert [e.ref for e in sub.evidence] == [f"http://{HOST}/api/partner"]


def test_variant_probes_only_where_a_page_has_a_policy():
    site = Site()
    CorsVariantsCheck().run(_ctx(site, URLS))
    with_origin = [p for p, o in site.calls if o]
    assert with_origin.count("/about") == 1           # no policy: one outside-origin probe only
    assert with_origin.count("/api/me") == 1          # trusts any origin: the variants add nothing
    assert with_origin.count("/api/partner") == 3     # has a policy: the narrower origins are tried
    assert with_origin.count("/") == 3                # the start page: every kind, as before


def test_both_cors_checks_merge_into_one_finding():
    eng = Engagement(name="t")
    for check in (CorsCheck(), CorsVariantsCheck()):
        eng.add_findings(check.run(_ctx(Site(), URLS)))
    arb = [f for f in eng.findings if f.rule_id == "cors:arbitrary-origin"]
    assert len(arb) == 1 and arb[0].severity == Severity.HIGH


def test_session_cookie_set_on_an_inner_page_is_audited_once():
    found = CookieAuditCheck().run(_ctx(Site(), URLS))
    titles = sorted(f.title for f in found)
    assert titles == ["Cookie without HttpOnly flag set (sessionid)",
                      "Cookie without SameSite attribute (sessionid)"]     # http: Secure not asked
    assert {e.ref for f in found for e in f.evidence} == {f"http://{HOST}/login"}


def test_no_cookie_anywhere_no_finding():
    assert CookieAuditCheck().run(_ctx(Site(), [f"http://{HOST}/about"])) == []


def test_benchmark_gate():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools", "web_benchmark"))
    import bench
    res = bench.score()
    inj = res["injection"]
    assert inj["recall"] == 1.0 and inj["precision"] == 1.0, inj
    assert res["config_found"] == res["config_total"], res["config_coverage"]
