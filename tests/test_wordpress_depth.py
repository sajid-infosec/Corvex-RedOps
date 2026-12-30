"""WordPress depth engine (follow-up to P2-12): the added, signature-confirmed,
GET-only checks in ``WordPressDeepEnum``.

Each capability is exercised three ways: it fires on a crafted vulnerable/exposed
fixture (injected fake HTTP), stays silent on a patched/normal fixture, and degrades
gracefully when the network raises. All mocked — no live target, no external lookups.

Coverage added here (not duplicating the existing user-enum / config-exposure tests):
  * known-vulnerable / abandoned plugin & theme vs the offline seed (readme.txt / style.css)
  * the fuller config-backup / config-leak path set (.save/.old/.swp/wp-config.txt/…)
  * reachable wp-admin/install.php and wp-admin/upgrade.php
  * plugin/theme file-editors and installers served without authentication
  * directory listing on wp-content/ and wp-content/plugins/
  * full-path disclosure via a single safe array-param probe
  * module-level supersede: a config leak native + deep both see is reported once
"""
from __future__ import annotations

import pytest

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


class _Site(HttpClient):
    """Base fake site: 404 for everything; subclasses override ``handle``."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        s = urlsplit(url)
        return self.handle(s.path or "/", s.query)

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    def handle(self, path, query):
        return _r(404, "not found")


def _scan(http):
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/", metadata={})
    return WordPressDeepEnum().scan(asset, _Ctx(http))


def _titles(fs, needle):
    return [f for f in fs if needle.lower() in (f.title or "").lower()]


_PHP_CFG = ("<?php\ndefine('DB_NAME','wp');\ndefine('DB_PASSWORD','s3cr3t');\n"
            "define('AUTH_KEY','abc');\n$table_prefix='wp_';\n")
_AUTOINDEX = ("<html><head><title>Index of /x</title></head><body>"
              "<h1>Index of /x</h1><a href='../'>Parent Directory</a>"
              "<a href='a/'>a/</a></body></html>")


# =================================================== known-vulnerable / abandoned
class VulnPluginSite(_Site):
    """A shipped-seed plugin (contact-form-7) at a known-vulnerable version."""
    def handle(self, path, query):
        if path == "/wp-content/plugins/contact-form-7/readme.txt":
            return _r(200, "=== Contact Form 7 ===\nStable tag: 5.3.1\n")
        return _r(404, "not found")


def test_known_vulnerable_plugin_fires_offline(monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")        # the seed is offline by design
    fs = _scan(VulnPluginSite())
    kv = _titles(fs, "known-vulnerable wordpress plugin: contact-form-7")
    assert kv, "expected a known-vulnerable finding for contact-form-7 5.3.1"
    f = kv[0]
    assert f.severity.value == "high" and f.category == "A06:2021"
    assert "5.3.1" in f.title
    assert any("CVE-2020-35489" in r for r in f.references)
    assert f.location.endswith("wp-content/plugins/contact-form-7/readme.txt")


class PatchedPluginSite(_Site):
    def handle(self, path, query):
        if path == "/wp-content/plugins/contact-form-7/readme.txt":
            return _r(200, "=== Contact Form 7 ===\nStable tag: 5.3.2\n")   # fixed release
        return _r(404, "not found")


def test_known_vulnerable_plugin_silent_when_patched():
    assert _titles(_scan(PatchedPluginSite()), "known-vulnerable") == []


class _ThemeSite(_Site):
    def __init__(self, slug, version):
        self.slug, self.version = slug, version

    def handle(self, path, query):
        if path == f"/wp-content/themes/{self.slug}/style.css":
            return _r(200, f"/*\nTheme Name: Demo\nVersion: {self.version}\n*/", "text/css")
        return _r(404, "not found")


def test_known_vulnerable_theme_version_match(monkeypatch):
    # exercises the theme (style.css) path and the numeric version-ceiling compare
    from pentestiq.modules import wordpress as wp
    monkeypatch.setitem(wp._KNOWN_VULNERABLE, ("themes", "demo-theme"),
                        {"max_version": "2.0", "fixed": "2.1", "issue": "stored XSS",
                         "cve": ["CVE-2021-99999"]})
    fs = _scan(_ThemeSite("demo-theme", "1.9"))              # 1.9 <= 2.0
    kv = _titles(fs, "known-vulnerable wordpress theme: demo-theme")
    assert kv and kv[0].severity.value == "high" and "1.9" in kv[0].title


def test_abandoned_component_flagged(monkeypatch):
    from pentestiq.modules import wordpress as wp
    monkeypatch.setitem(wp._KNOWN_VULNERABLE, ("themes", "legacy-theme"),
                        {"abandoned": True, "issue": "no longer maintained"})
    fs = _scan(_ThemeSite("legacy-theme", "1.0"))
    ab = _titles(fs, "abandoned/unmaintained wordpress theme: legacy-theme")
    assert ab and ab[0].severity.value == "medium" and ab[0].category == "A06:2021"


class CatchAllReadme(_Site):
    """A server that answers every readme.txt 200 with readme-like content."""
    def handle(self, path, query):
        if path.endswith("/readme.txt"):
            return _r(200, "=== Anything ===\nStable tag: 1.0\n")
        return _r(404, "not found")


def test_known_vuln_guard_skips_catch_all_server():
    # the random-slug guard must abandon version probing on a catch-all server
    assert _titles(_scan(CatchAllReadme()), "known-vulnerable") == []


# =================================================== config-backup / leak patterns
class ConfigLeakSite(_Site):
    def __init__(self, leak_path):
        self.leak = "/" + leak_path

    def handle(self, path, query):
        return _r(200, _PHP_CFG) if path == self.leak else _r(404, "not found")


@pytest.mark.parametrize("path,needle", [
    ("wp-config.php.save", "(wp-config.php.save)"),
    ("wp-config.php.old", "(wp-config.php.old)"),
    ("wp-config.php.orig", "(wp-config.php.orig)"),
    (".wp-config.php.swp", "(.wp-config.php.swp)"),
    ("wp-config.php.swp", "(wp-config.php.swp)"),
    ("wp-config.txt", "(wp-config.txt)"),
    ("wp-config.php.txt", "(wp-config.php.txt)"),
])
def test_config_leak_variant_fires(path, needle):
    fs = _scan(ConfigLeakSite(path))
    hits = _titles(fs, needle)
    assert hits, f"expected a config-leak finding for {path}"
    assert hits[0].severity.value == "high" and hits[0].category == "A05:2021"
    assert hits[0].location.endswith(path)


class ConfigHtmlSite(_Site):
    """Every config path returns an HTML 'not found' page (soft 404), not raw config."""
    def handle(self, path, query):
        if "wp-config" in path:
            return _r(200, "<!DOCTYPE html><html><body>Page not found</body></html>")
        return _r(404, "not found")


def test_config_leak_silent_on_html_200():
    fs = _scan(ConfigHtmlSite())
    assert _titles(fs, "config backup") == []
    assert _titles(fs, "config swap") == []
    assert _titles(fs, "config exposed") == []


# =================================================== install.php / upgrade.php
class InstallSetupSite(_Site):
    def handle(self, path, query):
        if path == "/wp-admin/install.php":
            return _r(200, '<html><body><form action="install.php?step=2">'
                           '<input name="weblog_title"><input type="password" name="admin_password">'
                           '<input name="admin_email"></form></body></html>')
        return _r(404, "not found")


def test_install_wizard_reachable_high():
    h = _titles(_scan(InstallSetupSite()), "setup/installation wizard reachable")
    assert h and h[0].severity.value == "high"


class InstalledSite(_Site):
    def handle(self, path, query):
        if path == "/wp-admin/install.php":
            return _r(200, "<html><body>You appear to have already installed WordPress. "
                           "Already Installed.</body></html>")
        return _r(404, "not found")


def test_install_already_installed_low():
    h = _titles(_scan(InstalledSite()), "install endpoint reachable")
    assert h and h[0].severity.value == "low"


class InstallRedirectSite(_Site):
    def handle(self, path, query):
        if path == "/wp-admin/install.php":
            return _r(302, "", headers={"Location": "http://wp.test/wp-login.php"})
        return _r(404, "not found")


def test_install_silent_on_login_redirect():
    assert _titles(_scan(InstallRedirectSite()), "install") == []


class UpgradeSite(_Site):
    def handle(self, path, query):
        if path == "/wp-admin/upgrade.php":
            return _r(200, "<html><body><h1>Database Update Required</h1>"
                           "Update WordPress Database</body></html>")
        return _r(404, "not found")


def test_upgrade_endpoint_reachable_medium():
    h = _titles(_scan(UpgradeSite()), "database-upgrade endpoint reachable")
    assert h and h[0].severity.value == "medium"


# =================================================== file editors / installers
class _AdminUiSite(_Site):
    def __init__(self, path, body):
        self.p, self.b = "/" + path, body

    def handle(self, path, query):
        return _r(200, self.b) if path == self.p else _r(404, "not found")


@pytest.mark.parametrize("path,body,label", [
    ("wp-admin/plugin-editor.php",
     '<body class="plugineditor"><textarea name="newcontent"></textarea></body>', "plugin file editor"),
    ("wp-admin/theme-editor.php",
     '<body class="theme-editor-php"><textarea name="newcontent"></textarea></body>', "theme file editor"),
    ("wp-admin/plugin-install.php",
     '<body class="plugin-install-php"><h1>Add Plugins</h1></body>', "plugin installer"),
    ("wp-admin/theme-install.php",
     '<body class="theme-install-php"><h1>Add Themes</h1></body>', "theme installer"),
])
def test_admin_editor_installer_exposed_high(path, body, label):
    fs = _scan(_AdminUiSite(path, body))
    h = _titles(fs, f"exposed wordpress {label}")
    assert h and h[0].severity.value == "high" and h[0].category == "A05:2021"
    assert h[0].location.endswith(path)


class AdminLoginPage(_Site):
    """Every wp-admin page returns the login form — the normal, SAFE case."""
    def handle(self, path, query):
        if path.startswith("/wp-admin/"):
            return _r(200, '<form name="loginform" id="loginform">'
                           '<input name="user_login"><input type="password" name="user_pass"></form>')
        return _r(404, "not found")


def test_admin_pages_silent_on_login_form():
    fs = _scan(AdminLoginPage())
    assert _titles(fs, "exposed wordpress") == []
    assert _titles(fs, "install") == []            # login page => neither 'setup' nor 'installed'
    assert _titles(fs, "upgrade") == []


# =================================================== directory listing
class DirListSite(_Site):
    def __init__(self, listed):
        self.listed = "/" + listed

    def handle(self, path, query):
        return _r(200, _AUTOINDEX) if path == self.listed else _r(404, "not found")


@pytest.mark.parametrize("path,needle", [
    ("wp-content/", "wp-content directory listing"),
    ("wp-content/plugins/", "plugins directory listing"),
    ("wp-content/uploads/", "uploads directory listing"),
])
def test_directory_listing_variant_fires(path, needle):
    fs = _scan(DirListSite(path))
    h = _titles(fs, needle)
    assert h and h[0].severity.value == "low" and h[0].location.endswith(path)


class NoIndexSite(_Site):
    def handle(self, path, query):
        if path.startswith("/wp-content"):
            return _r(200, "<html><body>Welcome</body></html>")
        return _r(404, "not found")


def test_directory_listing_silent_without_autoindex():
    assert _titles(_scan(NoIndexSite()), "directory listing") == []


# =================================================== full path disclosure
class FpdSite(_Site):
    def handle(self, path, query):
        if path == "/" and "author[]=1" in (query or ""):
            return _r(200, "<b>Warning</b>: Illegal string offset in "
                           "<b>/var/www/html/wp-includes/class-wp-query.php</b> on line 2345")
        return _r(404, "not found")


def test_full_path_disclosure_fires():
    fs = _scan(FpdSite())
    h = _titles(fs, "full path disclosure")
    assert h and h[0].severity.value == "medium"
    assert "/var/www/html/wp-includes" in (h[0].evidence[0].description or "")


class FpdCleanSite(_Site):
    def handle(self, path, query):
        if path == "/":
            return _r(200, "<html><body>Hello world</body></html>")   # no error, no abspath
        return _r(404, "not found")


def test_full_path_disclosure_silent_on_normal():
    assert _titles(_scan(FpdCleanSite()), "full path disclosure") == []


# =================================================== graceful degrade + clean site
class Boom(HttpClient):
    def request(self, method, url, headers=None, data=None):
        raise RuntimeError("connection reset")

    def get(self, url, headers=None):
        raise RuntimeError("connection reset")


def test_depth_checks_graceful_on_network_error():
    # every probe throws -> partial (empty) results, never a crash
    assert _scan(Boom()) == []


class CleanWpSite(_Site):
    """A hardened WordPress site: homepage + wp-json only, wp-admin redirects to login."""
    def handle(self, path, query):
        if path == "/":
            return _r(200, '<html><head><meta name="generator" content="WordPress 6.4">'
                           '</head><body>wp-content</body></html>')
        if path == "/wp-json/":
            return _r(200, '{"namespaces":["wp/v2"]}', "application/json")
        if path.startswith("/wp-admin/"):
            return _r(302, "", headers={"Location": "http://wp.test/wp-login.php"})
        return _r(404, "not found")


def test_no_false_positives_on_clean_site():
    fs = _scan(CleanWpSite())
    for n in ("known-vulnerable", "abandoned", "config backup", "config swap", "config exposed",
              "install", "upgrade", "exposed wordpress", "directory listing", "full path disclosure"):
        assert _titles(fs, n) == [], f"unexpected finding for {n!r} on a clean site"


# =================================================== module-level supersede (no double-report)
class ConfigSaveSite(HttpClient):
    """wp-config.php.save leaks raw config — both the shallow native check and the deep
    engine probe this exact path, so the module must report it exactly once."""
    def request(self, method, url, headers=None, data=None):
        from urllib.parse import urlsplit
        p = urlsplit(url).path or "/"
        if p == "/wp-config.php.save":
            return _r(200, _PHP_CFG)
        return _r(404, "not found")

    def get(self, url, headers=None):
        return self.request("GET", url, headers)


def test_module_supersedes_native_config_leak(monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")       # no WordPress.org lookups
    asset = Asset(type=AssetType.WORDPRESS, identifier="http://wp.test/",
                  metadata={"wp_active_probe": False})
    fs = WordPressModule().assess(_Ctx(ConfigSaveSite(), asset=asset))
    saves = [f for f in fs if f.location and f.location.endswith("wp-config.php.save")]
    assert len(saves) == 1, "config leak must be reported once, not by both engines"
    assert "(wp-config.php.save)" in saves[0].title         # the richer deep finding survived
    assert saves[0].severity.value == "high"
