"""M-8: the injection fuzzer reaches the endpoints the crawler found.

On a single-page app the fuzzer spent its whole budget on guessed parameter
names against "/" (twice) and a script bundle, and never reached the search
endpoint named in the bundle — where one request confirmed SQL injection:
  * the script extractor dropped strings with a query ("/rest/products/search?q=");
  * "/" and "" were two different points; script files were fuzz targets;
  * crawled endpoints came after the root, behind the point cap;
  * every guessed name cost ~100 requests, even where the endpoint ignores it.
"""
from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit

from pentestiq.checks.base import CheckContext, HttpClient, Response
from pentestiq.checks.engine import build_context
from pentestiq.checks.fuzz_check import InjectionFuzzCheck
from pentestiq.crawler.crawler import Crawler
from pentestiq.crawler.parser import extract_js_endpoints
from pentestiq.fuzzing import InjectionFuzzer, build_points
from pentestiq.fuzzing.points import InjectionPoint, is_static
from pentestiq.models import Asset, AssetType

BASE = "http://shop.test"
SHELL = ("<!doctype html><html><head><title>Shop</title></head><body><app-root></app-root>"
         "<script src=\"/runtime.js\"></script><script src=\"/main.js\"></script></body></html>")
BUNDLE = ";".join(
    [f'this.http.get(this.host+"/api/Thing{i}/")' for i in range(40)]
    + ['this.http.get(this.host+"/rest/user/whoami")',
       'this.http.get(this.host+"/assets/i18n/en.json")',
       'this.http.get(this.host+"/rest/products/search?q="+e)'])
PRODUCTS = [{"id": 1, "name": "Apple Juice"}, {"id": 2, "name": "Banana Juice"}]


class Shop(HttpClient):
    """An app shell for every unknown path; JSON APIs that ignore unknown
    parameters; a search endpoint that puts q into SQL unescaped."""

    def __init__(self):
        self.log: list[str] = []

    def request(self, method, url, headers=None, data=None):
        self.log.append(url)
        sp = urlsplit(url)
        path, q = sp.path or "/", dict(parse_qsl(sp.query, keep_blank_values=True))

        def out(status, body, ctype="application/json"):
            return Response(status=status, headers={"content-type": ctype}, text=body,
                            elapsed_ms=2, url=url)
        if path in ("/main.js", "/runtime.js"):
            return out(200, BUNDLE if path == "/main.js" else "/*rt*/", "application/javascript")
        if path == "/rest/products/search":
            term = q.get("q", "")
            if "'" in term:
                return out(500, json.dumps({"error": "SQLITE_ERROR: unrecognized token: \"'\""}))
            hits = [p for p in PRODUCTS if term.lower() in p["name"].lower()]
            return out(200, json.dumps({"status": "success", "data": hits}))
        if path.startswith("/api/") or path.startswith("/rest/"):
            return out(200, json.dumps({"status": "success", "data": []}))
        return out(200, SHELL, "text/html")


def _scan(http, max_requests=600, more_params=None):
    crawl = Crawler(http=http).crawl(BASE)
    meta = {**crawl.to_check_metadata(), "allow_active": True,
            "fuzz_max_points": 30, "fuzz_max_requests": max_requests}
    meta["params"] = {**meta["params"], **(more_params or {})}
    notes: list[str] = []
    cx = build_context(Asset(type=AssetType.WEB, identifier=BASE, metadata=meta),
                       http=http, run_note=notes.append)
    return InjectionFuzzCheck().run(cx), notes


def test_script_strings_with_a_query_are_endpoints_with_known_parameters():
    eps = extract_js_endpoints('a.get(this.h+"/rest/products/search?q="+e)', BASE + "/")
    assert eps == [BASE + "/rest/products/search?q="]
    crawl = Crawler(http=Shop()).crawl(BASE)
    assert crawl.params.get("/rest/products/search") == ["q"]


def test_spa_search_sqli_is_found_within_the_default_budget():
    http = Shop()
    findings, notes = _scan(http)
    titles = [f.title for f in findings]
    assert "SQL injection (error-based) in parameter 'q'" in titles, titles
    assert any("/rest/products/search" in (f.location or "") for f in findings)
    # scripts are never fuzzed, and the shell at "/" costs two requests, not hundreds
    fuzzed = [u for u in http.log if "?" in u]
    assert not [u for u in fuzzed if urlsplit(u).path.endswith(".js")]
    assert len([u for u in fuzzed if (urlsplit(u).path or "/") == "/"]) <= 2


def test_ignored_guessed_names_cost_two_requests_per_endpoint():
    http = Shop()
    points = [InjectionPoint("GET", f"{BASE}/api/Thing1/", "query", n, guessed=True)
              for n in ("id", "q", "search", "name")]
    ctx = CheckContext(asset=Asset(type=AssetType.WEB, identifier=BASE), base_url=BASE, http=http)
    fz = InjectionFuzzer(http=http)
    assert fz.run(points, ctx) == []
    assert len(http.log) == 2
    assert fz.coverage["ignored"] == 4 and fz.coverage["fuzzed"] == 0


def test_a_guessed_name_the_endpoint_reads_is_fuzzed():
    http = Shop()
    points = [InjectionPoint("GET", f"{BASE}/rest/products/search", "query", n, guessed=True)
              for n in ("id", "q")]
    ctx = CheckContext(asset=Asset(type=AssetType.WEB, identifier=BASE), base_url=BASE, http=http)
    fz = InjectionFuzzer(http=http)
    found = fz.run(points, ctx)
    assert [f["param"] for f in found] == ["q"]
    assert fz.coverage["ignored"] == 1           # "id" changes nothing on the search


def test_point_order_known_first_api_before_root_no_static_no_duplicate_root():
    meta = {"params": {"/main.js": ["v"], "/": ["lang"], "/rest/products/search": ["q"]},
            "data_endpoints": ["/", "/main.js", "/assets/i18n/en.json", "/about", "/api/Users"]}
    ctx = CheckContext(asset=Asset(type=AssetType.WEB, identifier=BASE), base_url=BASE,
                       http=Shop(), extra=meta)
    pts = build_points(ctx, max_points=30)
    known = [p for p in pts if not p.guessed]
    assert [(urlsplit(p.url).path, p.param) for p in known] == [("/rest/products/search", "q"), ("/", "lang")]
    guessed_paths = list(dict.fromkeys(urlsplit(p.url).path for p in pts if p.guessed))
    assert guessed_paths == ["/api/Users", "/about", "/"]
    assert len({p.key() for p in pts}) == len(pts)
    assert all(not is_static(p.url) for p in pts)


def test_budget_exhaustion_is_reported_when_known_parameters_are_left():
    _, notes = _scan(Shop(), max_requests=5, more_params={"/rest/basket": ["id"]})
    assert notes == ["Injection testing reached its request budget with 1 known parameter(s) "
                     "untested; a thorough scan has a larger budget."]
    _, notes = _scan(Shop())                       # everything known was tested: no note
    assert notes == []
