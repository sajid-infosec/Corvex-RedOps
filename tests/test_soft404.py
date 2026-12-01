"""H-5: sites that answer every path with the same page (single-page apps,
catch-all routes) don't produce "exposed file" findings; real exposures still do."""
from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import urlsplit

from pentestiq.bas import EXPOSED, report_dict, run_bas
from pentestiq.checks.base import CheckContext, HttpClient, Response
from pentestiq.checks.inventory_checks import ShadowEndpointCheck
from pentestiq.checks.soft404 import Soft404, same_page
from pentestiq.checks.web_passive import InfoDisclosureCheck, _looks_real
from pentestiq.checks.wordpress_checks import WordPressNativeChecks
from pentestiq.models import Asset, AssetType

# an app shell with everything the old .env test keyed on: "=", KEY, PASS, DB, > 200 chars
SPA = ("<!doctype html><html><head><title>Shop</title><script src=/main.js></script></head>"
       "<body><div id=app data-x=1></div><script>document.addEventListener('keydown',f);"
       "var PASSWORD_HINT='Password'; var DB='dashboard';</script>" + "<p>x</p>" * 40 + "</body></html>")


class Site(HttpClient):
    """Serves the SPA shell for every path, plus any real files given."""

    def __init__(self, files=None, missing_status=200, echo=False):
        self.files, self.missing_status, self.echo = files or {}, missing_status, echo

    def request(self, method, url, headers=None, data=None):
        path = urlsplit(url).path
        if path in self.files:
            return Response(status=200, headers={}, text=self.files[path], elapsed_ms=1, url=url)
        if self.missing_status != 200:
            return Response(status=self.missing_status, headers={}, text="not found", elapsed_ms=1, url=url)
        body = SPA.replace("</body>", f"<!-- route {path} --></body>") if self.echo else SPA
        return Response(status=200, headers={}, text=body, elapsed_ms=1, url=url)


def _ctx(http):
    return CheckContext(asset=Asset(type=AssetType.WEB, identifier="https://app.test"),
                        base_url="https://app.test", http=http, extra={"_base_resp": None})


def _titles(http):
    return [f.title for f in InfoDisclosureCheck().run(_ctx(http))]


def test_spa_shell_is_not_an_exposed_file():
    for http in (Site(), Site(echo=True)):           # also when the page echoes the path
        t = _titles(http)
        assert not any("Exposed" in x or "Backup" in x for x in t), t


def test_real_env_on_an_spa_is_still_reported():
    t = _titles(Site(files={"/.env": "APP_ENV=prod\nDB_PASSWORD=hunter2\nAPI_KEY=abc\n"}))
    assert "Exposed environment file (.env)" in t


def test_real_files_on_a_site_with_honest_404s_are_reported():
    t = _titles(Site(missing_status=404, files={
        "/.git/config": "[core]\n\trepositoryformatversion = 0\n",
        "/backup.zip": "PK\x03\x04" + "x" * 50}))
    assert "Exposed .git repository" in t and "Backup file accessible" in t


def test_content_tests_want_the_real_thing():
    assert _looks_real("/.env", "DB_PASSWORD=x\nSECRET_KEY=y") is True
    assert _looks_real("/.env", "export AWS_SECRET_ACCESS_KEY=y") is True
    assert _looks_real("/.env", SPA) is False                       # HTML is not an env file
    assert _looks_real("/.env", "NODE_ENV=production\n") is False   # no credential-like name
    assert _looks_real("/backup.zip", "<html>" + "x" * 500) is False
    assert _looks_real("/backup.zip", "PK\x03\x04rest") is True


def test_baseline_mimics_the_probe_shape():
    asked = []
    s = Soft404(lambda p: asked.append(p) or Response(404, {}, "", 1, p))
    for p in ("/.env", "/.git/config", "/backup.zip", "/admin", "wp-content/debug.log"):
        s.is_soft404(Response(200, {}, "x", 1, p), p)
    # 4 shapes, each asked once: dotfile (.env and .git/config share it), .zip, plain, relative .log
    assert len(asked) == 4
    assert asked[0].startswith("/.cvx-") and asked[1].startswith("/cvx-") and asked[1].endswith(".zip")
    assert asked[2].startswith("/cvx-") and "." not in asked[2]
    assert asked[3].startswith("cvx-") and asked[3].endswith(".log")


def test_same_page_tolerates_small_differences_only():
    r = lambda t: Response(200, {}, t, 1, "u")
    assert same_page(r(SPA), r(SPA.replace("Shop", "Shop ")))
    assert not same_page(r(SPA), r("DB_PASSWORD=x"))
    assert not same_page(r(SPA), Response(404, {}, SPA, 1, "u"))


def test_attack_simulation_admin_on_an_spa_is_not_open():
    d = report_dict(run_bas("https://app.test", http=Site(), authorized=True,
                            check_ids=["admin-exposure"]))
    assert {r["id"]: r["status"] for r in d["results"]}["admin-exposure"] != EXPOSED
    d = report_dict(run_bas("https://app.test", authorized=True, check_ids=["admin-exposure"],
                            http=Site(files={"/admin": "<html><h1>Administration</h1></html>"})))
    assert {r["id"]: r["status"] for r in d["results"]}["admin-exposure"] == EXPOSED


def test_wordpress_exposed_files_ignore_the_catch_all_page():
    ctx = SimpleNamespace(extra={"checks_http_client": Site()}, logger=None, rate_limiter=None)
    out = WordPressNativeChecks().scan(Asset(type=AssetType.WORDPRESS, identifier="https://app.test"), ctx)
    assert not any("exposed" in f.title.lower() or "listing" in f.title.lower() for f in out), \
        [f.title for f in out]


def test_shadow_endpoints_ignore_a_host_that_answers_everything():
    meta = {"documented_paths": ["/api/users/{id}"], "discovered_paths": ["/api/debug", "/api/users/7"]}
    ctx = CheckContext(asset=Asset(type=AssetType.API, identifier="https://api.test", metadata=meta),
                       base_url="https://api.test", http=Site(), extra={})
    assert ShadowEndpointCheck().run(ctx) == []
    ctx.http = Site(files={"/api/debug": '{"debug": true, "env": "prod"}'})
    assert [f.title for f in ShadowEndpointCheck().run(ctx)] == ["Undocumented endpoint exposed: /api/debug"]
