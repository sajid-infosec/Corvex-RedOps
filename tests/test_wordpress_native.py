"""Native WordPress checks — must find issues with no external tools (no WPScan)."""
from __future__ import annotations

from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.wordpress_checks import WordPressNativeChecks
from pentestiq.models import Asset, AssetType


class WpSite(HttpClient):
    """A canned vulnerable WordPress site."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        q = urlsplit(url).query
        if p == "/" and not q:
            return self._r(200, '<html><head><meta name="generator" content="WordPress 6.2.1">'
                                '</head><body>wp-content</body></html>')
        if p == "/wp-login.php":
            return self._r(200, '<form><input name="user_login"></form>')
        if p == "/wp-json/":
            return self._r(200, '{"namespaces":["wp/v2"]}', "application/json")
        if p == "/wp-json/wp/v2/users":
            return self._r(200, '[{"id":1,"slug":"admin"},{"id":2,"slug":"editor"}]', "application/json")
        if p == "/xmlrpc.php":
            return self._r(405, "XML-RPC server accepts POST requests only.")
        if p == "/wp-content/debug.log":
            return self._r(200, "[08-Sep-2026] PHP Notice: ... debug data")
        if p == "/readme.html":
            return self._r(200, "<html><body>Version 6.2.1</body></html>")
        return self._r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    @staticmethod
    def _r(status, text, ctype="text/html"):
        return Response(status=status, headers={"content-type": ctype}, text=text,
                        elapsed_ms=1.0, url="http://wp.test/")


class _Ctx:
    class _L:
        def info(self, *a, **k): pass
        def error(self, *a, **k): pass
        def warning(self, *a, **k): pass
    logger = _L()
    rate_limiter = None
    def __init__(self, http):
        self.extra = {"checks_http_client": http}


def _findings():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    return WordPressNativeChecks().scan(asset, _Ctx(WpSite()))


def test_wordpress_native_detects_and_reports():
    fs = _findings()
    titles = " | ".join(f.title for f in fs)
    assert "WordPress detected" in titles
    assert "version 6.2.1" in titles.lower() or "6.2.1" in titles
    assert any("user enumeration" in f.title.lower() for f in fs)
    assert any("xml-rpc" in f.title.lower() for f in fs)
    assert any("debug log" in f.title.lower() for f in fs)


def test_wordpress_native_user_enum_severity_and_users():
    fs = _findings()
    enum = [f for f in fs if "user enumeration" in f.title.lower()][0]
    assert enum.severity.value == "medium"
    ev = " ".join(e.ref + (e.description or "") for e in enum.evidence)
    assert "admin" in ev and "editor" in ev


def test_wordpress_native_non_wp_site_is_quiet():
    class Empty(HttpClient):
        def request(self, m, url, headers=None, data=None):
            return Response(status=404, headers={}, text="", elapsed_ms=1.0, url=url)
        def get(self, url, headers=None):
            return self.request("GET", url, headers)
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://plain.test/", metadata={})
    fs = WordPressNativeChecks().scan(asset, _Ctx(Empty()))
    # no WP signals, nothing exposed -> no findings (no false positives)
    assert fs == []


# ---- round 6 (7 Dec 2026): plugins, outdated flagging, author-scan, auto-detect ----
import types
import pytest
from pentestiq.checks.wordpress_checks import WordPressNativeChecks as _WP, wordpress_signal


class WpSite2(HttpClient):
    """A WordPress site that exposes plugins via asset URLs and enumerates users by author scan."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p, q = (urlsplit(url).path or "/"), urlsplit(url).query
        if p == "/" and not q:
            return self._r(200,
                '<html><head>'
                '<script src="/wp-includes/js/wp-embed.min.js?ver=6.2.1"></script>'
                '<link href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.1">'
                '<link href="/wp-content/plugins/wp-super-cache/x.css">'
                '<link href="/wp-content/themes/twentytwenty/style.css?ver=1.9">'
                '</head><body>wp-content</body></html>')
        if p == "/wp-json/":
            return self._r(200, '{"namespaces":["wp/v2"]}', "application/json")
        if p == "/wp-json/wp/v2/users":
            return self._r(500, '{"code":"rest_user_cannot_view"}', "application/json")   # hardened
        if p == "/" and q == "author=1":
            return self._r(200, '<html><link rel="canonical" href="http://wp.test/author/adminuser/"></html>')
        if p == "/readme.html":
            return self._r(200, "<html><body><h1>WordPress</h1>Version 6.2.1</body></html>")
        if p == "/wp-content/plugins/wp-super-cache/readme.txt":
            return self._r(200, "=== WP Super Cache ===\nStable tag: 1.7.1\n")
        if p == "/xmlrpc.php":
            return self._r(405, "XML-RPC server accepts POST requests only.")
        return self._r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    @staticmethod
    def _r(status, text, ctype="text/html"):
        return Response(status=status, headers={"content-type": ctype}, text=text, elapsed_ms=1.0, url="http://wp.test/")


_LATEST = {("contact-form-7", "plugins"): "6.0.5", ("wp-super-cache", "plugins"): "1.12.4",
           ("twentytwenty", "themes"): "2.8", ("", "core"): "6.4.3"}


def _wp_with_versions():
    chk = _WP()
    chk._latest_version = lambda slug, kind="plugins": _LATEST.get((slug, kind))
    return chk


def test_wp_flags_outdated_plugins_and_enumerates():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(WpSite2()))
    t = " | ".join(f.title for f in fs)
    assert "Outdated WordPress plugin: contact-form-7 5.3.1 (latest 6.0.5)" in t
    assert "Outdated WordPress plugin: wp-super-cache 1.7.1 (latest 1.12.4)" in t   # version read from readme.txt
    assert "Outdated WordPress theme: twentytwenty 1.9 (latest 2.8)" in t
    outdated = [f for f in fs if f.title.startswith("Outdated")]
    assert all(f.severity.value == "medium" for f in outdated)


def test_wp_core_outdated_when_behind_latest():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(WpSite2()))
    core = [f for f in fs if "core version" in f.title.lower()][0]
    assert "6.2.1" in core.title and "outdated" in core.title.lower() and core.severity.value == "medium"


def test_wp_user_enum_by_author_scan_200_body():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(WpSite2()))
    enum = [f for f in fs if "user enumeration" in f.title.lower()]
    assert enum and "adminuser" in " ".join(e.description or "" for e in enum[0].evidence)


def test_wp_readme_html_flagged_exposed():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(WpSite2()))
    assert any("readme.html accessible" in f.title for f in fs)


def test_wordpress_signal_helper():
    assert wordpress_signal('<link href="/wp-content/plugins/x/a.css">')
    assert wordpress_signal('<meta name="generator" content="WordPress 6.2">')
    assert not wordpress_signal("<html><body>a plain site</body></html>")


def test_web_module_auto_detects_wordpress(monkeypatch):
    # a web asset that is WordPress gets the WordPress checks without being pre-classified
    from pentestiq.modules.web import WebModule
    monkeypatch.setattr(_WP, "_latest_version", lambda self, slug, kind="plugins": _LATEST.get((slug, kind)))
    crawl = types.SimpleNamespace(
        assets=["http://wp.test/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.1",
                "http://wp.test/wp-includes/js/wp-embed.min.js?ver=6.2.1"],
        urls=["http://wp.test/"])
    asset = Asset(type=AssetType.WEB, identifier="http://wp.test/", metadata={})
    ctx = _Ctx(WpSite2()); ctx.asset = asset; ctx.extra["crawl"] = crawl
    fs = WebModule()._wordpress_if_detected(ctx)
    t = " | ".join(f.title for f in fs)
    assert "WordPress detected" in t
    assert "Outdated WordPress plugin: contact-form-7" in t
    assert "crawled_assets" not in ctx.extra            # restored after the run


def test_web_module_skips_wordpress_on_a_plain_site(monkeypatch):
    from pentestiq.modules.web import WebModule
    class Plain(HttpClient):
        def request(self, m, url, headers=None, data=None):
            return Response(status=200, headers={}, text="<html><body>hello</body></html>", elapsed_ms=1.0, url=url)
        def get(self, url, headers=None):
            return self.request("GET", url, headers)
    crawl = types.SimpleNamespace(assets=["http://x.test/style.css"], urls=["http://x.test/"])
    asset = Asset(type=AssetType.WEB, identifier="http://x.test/", metadata={})
    ctx = _Ctx(Plain()); ctx.asset = asset; ctx.extra["crawl"] = crawl
    assert WebModule()._wordpress_if_detected(ctx) == []


class WpAssetlessSite(HttpClient):
    """WordPress that shows no plugin assets on the homepage (cache/plain pages) — only active
    readme.txt probing can enumerate its plugins."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = (urlsplit(url).path or "/")
        if p == "/":
            return self._r(200, "<!DOCTYPE html><html><head></head><body>cached</body></html>")
        if p == "/wp-json/":
            return self._r(200, '{"namespaces":["wp/v2"]}', "application/json")
        if p == "/wp-content/plugins/contact-form-7/readme.txt":
            return self._r(200, "=== Contact Form 7 ===\nStable tag: 5.3.1\n")
        if p == "/wp-content/plugins/wp-super-cache/readme.txt":
            return self._r(200, "=== WP Super Cache ===\nStable tag: 1.7.1\n")
        if p == "/wp-content/themes/twentytwenty/style.css":
            return self._r(200, "/*\nTheme Name: Twenty Twenty\nVersion: 1.9\n*/")
        return self._r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    @staticmethod
    def _r(status, text, ctype="text/html"):
        return Response(status=status, headers={"content-type": ctype}, text=text, elapsed_ms=1.0, url="http://wp.test/")


def test_wp_active_probe_finds_plugins_without_page_assets():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(WpAssetlessSite()))
    t = " | ".join(f.title for f in fs)
    assert "Outdated WordPress plugin: contact-form-7 5.3.1 (latest 6.0.5)" in t
    assert "Outdated WordPress plugin: wp-super-cache 1.7.1 (latest 1.12.4)" in t
    assert "Outdated WordPress theme: twentytwenty 1.9 (latest 2.8)" in t


def test_wp_active_probe_skipped_on_catch_all_server():
    # a server that 200s every path (including a random slug) must not yield a plugin per slug
    class CatchAll(HttpClient):
        def request(self, m, url, headers=None, data=None):
            from urllib.parse import urlsplit
            if (urlsplit(url).path or "/") == "/wp-json/":
                return Response(200, {"content-type": "application/json"}, '{"namespaces":["wp/v2"]}', 1.0, url)
            return Response(200, {}, "=== anything ===\nStable tag: 9.9", 1.0, url)
        def get(self, url, headers=None): return self.request("GET", url, headers)
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    fs = _wp_with_versions().scan(asset, _Ctx(CatchAll()))
    assert not any(f.title.startswith(("Outdated WordPress plugin", "WordPress plugin detected")) for f in fs)


def test_wp_active_probe_can_be_disabled():
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={"wp_active_probe": False})
    ctx = _Ctx(WpAssetlessSite()); ctx.asset = asset
    fs = _wp_with_versions().scan(asset, ctx)
    assert not any("plugin" in f.title.lower() for f in fs)


def test_is_wordpress_true_from_wp_json_without_homepage_assets():
    asset = Asset(type=AssetType.WEB, identifier="http://wp.test/", metadata={})
    assert WordPressNativeChecks().is_wordpress(asset, _Ctx(WpAssetlessSite())) is True


def test_is_wordpress_false_on_plain_site():
    class Plain(HttpClient):
        def request(self, m, url, headers=None, data=None):
            return Response(200, {}, "<html><body>plain</body></html>", 1.0, url)
        def get(self, url, headers=None): return self.request("GET", url, headers)
    asset = Asset(type=AssetType.WEB, identifier="http://x.test/", metadata={})
    assert WordPressNativeChecks().is_wordpress(asset, _Ctx(Plain())) is False
