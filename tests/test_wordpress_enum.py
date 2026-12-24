"""Deep WordPress enumeration + config/exposure engine (P2-12).

Covers the module's ``WordPressDeepEnum``: multi-vector user enumeration (REST with
pagination and the rest_route fallback, author-archive redirect, oEmbed, feed,
users sitemap) deduped into one finding that names the vectors, plus signature-matched
config/exposure probes. All mocked — no live target, no external lookups.
"""
from __future__ import annotations

import json

from pentestiq.checks.base import HttpClient, Response
from pentestiq.modules.wordpress import WordPressModule, WordPressDeepEnum
from pentestiq.models import Asset, AssetType


# --------------------------------------------------------------------------- helpers
class _Ctx:
    class _L:
        def info(self, *a, **k): pass
        def error(self, *a, **k): pass
        def warning(self, *a, **k): pass
    logger = _L()
    rate_limiter = None

    def __init__(self, http, asset=None):
        self.extra = {"checks_http_client": http}
        if asset is not None:
            self.asset = asset


def _r(status, text, ctype="text/html", headers=None):
    h = {"content-type": ctype}
    if headers:
        h.update({k.lower(): v for k, v in headers.items()})
    return Response(status=status, headers=h, text=text, elapsed_ms=1.0, url="http://wp.test/")


def _scan(http):
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    return WordPressDeepEnum().scan(asset, _Ctx(http))


def _user_finding(fs):
    hits = [f for f in fs if "user enumeration" in f.title.lower()]
    return hits[0] if hits else None


def _user_evidence(f):
    return " ".join((e.ref or "") + " " + (e.description or "") for e in f.evidence)


# --------------------------------------------------------------------------- REST
class RestPaginated(HttpClient):
    """REST users spread over two pages; page 1 is full (100) so page 2 is fetched."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit, parse_qs
        p, q = (urlsplit(url).path or "/"), parse_qs(urlsplit(url).query)
        if p == "/wp-json/wp/v2/users":
            page = (q.get("page") or ["1"])[0]
            if page == "1":
                arr = [{"id": i, "slug": f"user{i:03d}"} for i in range(1, 101)]
                return _r(200, json.dumps(arr), "application/json")
            if page == "2":
                return _r(200, json.dumps([{"id": 101, "slug": "editor2"}]), "application/json")
            return _r(200, "[]", "application/json")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_rest_users_paginated_reads_second_page():
    fs = _scan(RestPaginated())
    f = _user_finding(fs)
    assert f is not None and f.severity.value == "medium"
    assert "101 user(s)" in f.title                      # 100 on page 1 + 1 on page 2, deduped
    ev = _user_evidence(f)
    assert "editor2" in ev and "user001" in ev           # a page-2-only user proves pagination
    assert "REST API" in ev


class RestRouteFallback(HttpClient):
    """Pretty permalink route is hardened (401); the ?rest_route= form still lists users."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p, q = (urlsplit(url).path or "/"), urlsplit(url).query
        if p == "/wp-json/wp/v2/users":
            return _r(401, '{"code":"rest_cannot_access"}', "application/json")
        if p == "/" and "rest_route=/wp/v2/users" in q:
            return _r(200, '[{"id":1,"slug":"restuser"}]', "application/json")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_rest_route_fallback_when_pretty_route_blocked():
    fs = _scan(RestRouteFallback())
    f = _user_finding(fs)
    assert f is not None
    ev = _user_evidence(f)
    assert "restuser" in ev and "REST API" in ev


# --------------------------------------------------------------------------- author archive
class AuthorRedirect(HttpClient):
    """?author=1 302-redirects to /author/adminuser/ (REST disabled)."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p, q = (urlsplit(url).path or "/"), urlsplit(url).query
        if p == "/" and q == "author=1":
            return _r(301, "", headers={"Location": "http://wp.test/author/adminuser/"})
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_author_archive_redirect_slug():
    fs = _scan(AuthorRedirect())
    f = _user_finding(fs)
    assert f is not None
    ev = _user_evidence(f)
    assert "adminuser" in ev and "author archive" in ev


class AuthorBodyCanonical(HttpClient):
    """No Location header; the author slug is only in the 200 body's canonical link."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p, q = (urlsplit(url).path or "/"), urlsplit(url).query
        if p == "/" and q == "author=1":
            return _r(200, '<link rel="canonical" href="http://wp.test/author/janedoe/"/>')
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_author_archive_slug_from_body():
    fs = _scan(AuthorBodyCanonical())
    f = _user_finding(fs)
    assert f is not None and "janedoe" in _user_evidence(f)


# --------------------------------------------------------------------------- oEmbed / feed / sitemap
class OEmbedSite(HttpClient):
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/wp-json/oembed/1.0/embed":
            return _r(200, '{"author_name":"Jane Admin","type":"rich"}', "application/json")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_oembed_author_name():
    fs = _scan(OEmbedSite())
    f = _user_finding(fs)
    assert f is not None
    ev = _user_evidence(f)
    assert "Jane Admin" in ev and "oEmbed" in ev


class FeedSite(HttpClient):
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/feed/":
            return _r(200,
                      '<rss><channel><item>'
                      '<dc:creator><![CDATA[bloguser]]></dc:creator></item>'
                      '<item><dc:creator>second</dc:creator></item></channel></rss>',
                      "application/rss+xml")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_feed_dc_creator():
    fs = _scan(FeedSite())
    f = _user_finding(fs)
    assert f is not None
    ev = _user_evidence(f)
    assert "bloguser" in ev and "second" in ev and "feed" in ev


class SitemapSite(HttpClient):
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/wp-sitemap-users-1.xml":
            return _r(200,
                      '<?xml version="1.0"?><urlset>'
                      '<url><loc>http://wp.test/author/siteadmin/</loc></url>'
                      '<url><loc>http://wp.test/author/contributor/</loc></url></urlset>',
                      "application/xml")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_sitemap_users():
    fs = _scan(SitemapSite())
    f = _user_finding(fs)
    assert f is not None
    ev = _user_evidence(f)
    assert "siteadmin" in ev and "contributor" in ev and "users sitemap" in ev


# --------------------------------------------------------------------------- dedup + vector attribution
class MultiVectorSite(HttpClient):
    """The same user leaks via several surfaces; the finding must dedup and name each vector."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit, parse_qs
        p, raw_q = (urlsplit(url).path or "/"), urlsplit(url).query
        q = parse_qs(raw_q)
        if p == "/wp-json/wp/v2/users":
            return _r(200, '[{"id":1,"slug":"admin"},{"id":2,"slug":"editor"}]', "application/json")
        if p == "/" and (q.get("author") or [""])[0] == "1":
            return _r(301, "", headers={"Location": "http://wp.test/author/admin/"})  # dup of REST "admin"
        if p == "/wp-json/oembed/1.0/embed":
            return _r(200, '{"author_name":"Jane Admin"}', "application/json")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_dedup_and_vector_attribution():
    fs = _scan(MultiVectorSite())
    f = _user_finding(fs)
    assert f is not None
    # admin (REST+author, deduped), editor (REST), "Jane Admin" (oEmbed) -> 3 unique
    assert "3 user(s)" in f.title
    ev = _user_evidence(f)
    for v in ("REST API", "author archive", "oEmbed"):
        assert v in ev


# --------------------------------------------------------------------------- config / exposure
class ExposedSite(HttpClient):
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/wp-json/wp/v2/users":
            return _r(200, '[{"id":1,"slug":"admin"}]', "application/json")   # users route open -> REST index bumps to medium
        if p == "/wp-config.php.bak":
            return _r(200, "<?php\ndefine('DB_NAME','wp');\ndefine('DB_PASSWORD','s3cr3t');\n$table_prefix='wp_';")
        if p == "/.env":
            return _r(200, "APP_ENV=production\nDB_HOST=localhost\nDB_PASSWORD=hunter2\n")
        if p == "/wp-content/debug.log":
            return _r(200, "[08-Sep-2026 10:11:12 UTC] PHP Notice:  Undefined index: foo in /var/www/x.php on line 9")
        if p == "/xmlrpc.php":
            return _r(405, "XML-RPC server accepts POST requests only.")
        if p == "/wp-json":
            return _r(200, '{"namespaces":["wp/v2","oembed/1.0"],"routes":{}}', "application/json")
        if p == "/wp-content/uploads/":
            return _r(200, "<html><head><title>Index of /wp-content/uploads</title></head>"
                           "<body><h1>Index of /wp-content/uploads</h1><a href='2026/'>2026/</a></body></html>")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def _by_title(fs, needle):
    return [f for f in fs if needle in f.title.lower()]


def test_exposures_each_hit_is_a_finding_with_right_severity():
    fs = _scan(ExposedSite())
    bak = _by_title(fs, "config backup exposed (wp-config.php.bak)")
    env = _by_title(fs, "environment file exposed")
    dbg = _by_title(fs, "debug log exposed")
    xml = _by_title(fs, "xml-rpc endpoint enabled")
    rest = _by_title(fs, "rest api exposed")
    ul = _by_title(fs, "uploads directory listing")
    assert bak and bak[0].severity.value == "high"
    assert env and env[0].severity.value == "high"
    assert dbg and dbg[0].severity.value == "medium"
    assert xml and xml[0].severity.value == "medium"
    assert rest and rest[0].severity.value == "medium"      # bumped because the /wp/v2/users route is open
    assert ul and ul[0].severity.value == "low"
    # every exposure carries the full URL as its location
    assert all(f.location and f.location.startswith("http://wp.test/") for f in (bak + env + dbg + xml + rest + ul))


class CleanSite(HttpClient):
    """200s that are NOT the real file (soft-404 HTML / empty) must not be flagged."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/.env":
            return _r(200, "<!DOCTYPE html><html><body>Page not found</body></html>")   # HTML, not env
        if p == "/wp-config.php.bak":
            return _r(200, "<html><body>404</body></html>")                              # HTML, not PHP
        if p == "/wp-content/uploads/":
            return _r(200, "<html><body>Welcome</body></html>")                          # no autoindex
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_exposures_no_false_positive_on_html_200():
    fs = _scan(CleanSite())
    assert _by_title(fs, "exposed") == []
    assert _by_title(fs, "directory listing") == []


# --------------------------------------------------------------------------- graceful degrade / offline / scope
class Boom(HttpClient):
    def request(self, method, url, headers=None, data=None):
        raise RuntimeError("connection reset")

    def get(self, url, headers=None):
        raise RuntimeError("connection reset")


def test_graceful_when_http_raises():
    # every probe throws -> partial (empty) results, never a crash
    assert _scan(Boom()) == []


def test_non_http_asset_is_quiet():
    asset = Asset(type=AssetType.WORDPRESS, identifier="not-a-url", metadata={})
    assert WordPressDeepEnum().scan(asset, _Ctx(ExposedSite())) == []


def test_offline_safe_still_enumerates_target(monkeypatch):
    # the deep engine makes no external lookups, so offline must not suppress target probing
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    fs = _scan(RestPaginated())
    assert _user_finding(fs) is not None


# --------------------------------------------------------------------------- module integration + supersede
class FullWpSite(HttpClient):
    """Triggers BOTH the shallow native checks and the deep engine for user-enum, xmlrpc
    and debug.log; also exposes readme.html which only the native checks report."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p, q = (urlsplit(url).path or "/"), urlsplit(url).query
        if p == "/" and not q:
            return _r(200, '<html><head><meta name="generator" content="WordPress 6.2.1">'
                           '</head><body>wp-content</body></html>')
        if p == "/wp-json/":
            return _r(200, '{"namespaces":["wp/v2"]}', "application/json")
        if p == "/wp-json/wp/v2/users":
            return _r(200, '[{"id":1,"slug":"admin"},{"id":2,"slug":"editor"}]', "application/json")
        if p == "/wp-json":
            return _r(200, '{"namespaces":["wp/v2"],"routes":{}}', "application/json")
        if p == "/xmlrpc.php":
            return _r(405, "XML-RPC server accepts POST requests only.")
        if p == "/wp-content/debug.log":
            return _r(200, "[08-Sep-2026] PHP Notice: debug data here")
        if p == "/readme.html":
            return _r(200, "<html><body><h1>WordPress</h1> Version 6.2.1</body></html>")
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_module_supersede_single_user_enum_and_keeps_native_unique(monkeypatch):
    # offline so the native checks' WordPress.org version lookup makes no network call
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={"wp_active_probe": False})
    fs = WordPressModule().assess(_Ctx(FullWpSite(), asset=asset))

    user_enum = [f for f in fs if "user enumeration" in f.title.lower()]
    assert len(user_enum) == 1                                   # deep supersedes the native one
    assert user_enum[0].location == "user enumeration (multi-vector)"

    assert len(_by_title(fs, "debug log exposed")) == 1          # overlap collapsed to the deep finding
    assert len([f for f in fs if "xml-rpc" in f.title.lower()]) == 1
    assert any("WordPress detected" in f.title for f in fs)      # native-only finding survives
    assert any("readme.html" in f.title.lower() for f in fs)     # native-unique exposure survives
