"""L-5: distinct native findings at the same place are not merged away.

Findings merge on asset + category + location so the same issue from two tools
becomes one record. Several native checks report different issues under one
category and location ("response", "cors", "set-cookie", one parameter), and the
merge kept only the first — an exposed backup disappeared behind ".env". Native
findings now carry a rule id in their identity; findings saved before that are
still recognised (retest, scheduled diff, engagement merge, alerts, trends).
"""
from __future__ import annotations

from urllib.parse import urlsplit

from pentestiq.analytics.alerts import AlertConfig, evaluate_exposure_alerts
from pentestiq.analytics.posture import trend_series
from pentestiq.checks.base import CheckContext, HttpClient, Response
from pentestiq.checks.config_checks import CorsCheck, SecurityHeadersCheck
from pentestiq.checks.engine import ALL_CHECKS
from pentestiq.checks.web_passive import CookieAuditCheck, CorsVariantsCheck, InfoDisclosureCheck
from pentestiq.models import Asset, AssetType, Engagement, Finding, Severity
from pentestiq.scheduling.diff import diff_findings
from pentestiq.workflow.retest import merge_retest

BASE = "https://app.test"
ASSET = Asset(type=AssetType.WEB, identifier=BASE)


class Site(HttpClient):
    """Honest 404s, plus the given files; a fixed set of response headers."""

    def __init__(self, files=None, headers=None, cors=None):
        self.files, self.headers, self.cors = files or {}, headers or {}, cors

    def request(self, method, url, headers=None, data=None):
        path = urlsplit(url).path or "/"
        hdrs = dict(self.headers)
        origin = (headers or {}).get("Origin")
        if origin and self.cors:
            hdrs.update(self.cors(origin))
        if path == "/":
            return Response(status=200, headers=hdrs, text="<html><body>home</body></html>",
                            elapsed_ms=1, url=url)
        if path in self.files:
            return Response(status=200, headers=hdrs, text=self.files[path], elapsed_ms=1, url=url)
        return Response(status=404, headers={}, text="not found", elapsed_ms=1, url=url)


def _ctx(http):
    return CheckContext(asset=ASSET, base_url=BASE, http=http, extra={"_base_resp": None})


def _run(http, *checks):
    eng = Engagement(name="t")
    for c in checks:
        eng.add_findings(c.run(_ctx(http)))
    return eng


EXPOSED = Site(files={
    "/.env": "APP_ENV=prod\nDB_PASSWORD=hunter2\nAPI_KEY=abc\n",
    "/backup.zip": "PK\x03\x04" + "x" * 64,
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n",
})


def test_env_backup_and_git_findings_all_survive():
    titles = sorted(f.title for f in _run(EXPOSED, InfoDisclosureCheck()).findings)
    assert titles == ["Backup file accessible", "Exposed .git repository",
                      "Exposed environment file (.env)"]


def test_exposed_file_evidence_points_at_the_file():
    eng = _run(EXPOSED, InfoDisclosureCheck())
    backup = next(f for f in eng.findings if f.title == "Backup file accessible")
    assert backup.evidence[0].ref == f"{BASE}/backup.zip"


def test_each_cookie_and_flag_is_its_own_finding():
    http = Site(headers={"set-cookie": "sessionid=a; Path=/, auth_token=b; Path=/"})
    titles = {f.title for f in _run(http, CookieAuditCheck()).findings}
    for name in ("sessionid", "auth_token"):
        assert f"Cookie without HttpOnly flag set ({name})" in titles
        assert f"TLS cookie without Secure flag set ({name})" in titles
        assert f"Cookie without SameSite attribute ({name})" in titles


def test_full_run_does_not_report_cookie_flags_twice():
    assert CookieAuditCheck in ALL_CHECKS
    assert not any(c.__name__ == "CookieFlagsCheck" for c in ALL_CHECKS)


def _reflect(origin):
    return {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}


def test_same_cors_issue_from_two_checks_merges_distinct_ones_do_not():
    eng = _run(Site(cors=_reflect), CorsCheck(), CorsVariantsCheck())
    by_rule = {f.rule_id: f for f in eng.findings}
    assert set(by_rule) == {"cors:arbitrary-origin", "cors:null-origin",
                            "cors:http-origin", "cors:subdomain-origin"}
    arbitrary = by_rule["cors:arbitrary-origin"]
    # the credentialed reflection (high) absorbed the plain one; both checks credited
    assert arbitrary.severity == Severity.HIGH
    assert len(arbitrary.evidence) == 2


def test_run_varying_detail_does_not_change_identity():
    keys = set()
    for server in ("nginx/1.18.0", "nginx/1.25.3"):
        f = next(x for x in SecurityHeadersCheck().run(_ctx(Site(headers={"server": server})))
                 if x.title.startswith("Server version"))
        keys.add(f.dedup_key)
    assert len(keys) == 1


def test_injection_findings_one_per_weakness_and_parameter(monkeypatch):
    import pentestiq.fuzzing as fuzzing
    from pentestiq.checks.fuzz_check import InjectionFuzzCheck

    def hit(cls, cwe, sev="critical"):
        return {"class": cls, "cwe": cwe, "owasp": "A03:2021", "severity": sev,
                "confidence": "high", "method": "GET", "url": f"{BASE}/search", "param": "q",
                "payload": "x", "evidence": "e"}

    class Fuzzer:
        def __init__(self, **kw):
            pass

        def run(self, points, ctx):
            return [hit("SQL injection (error-based)", "CWE-89"),
                    hit("SQL injection (time-blind)", "CWE-89"),
                    hit("Reflected XSS", "CWE-79", "high")]

    monkeypatch.setattr(fuzzing, "InjectionFuzzer", Fuzzer)
    monkeypatch.setattr(fuzzing, "build_points", lambda ctx, max_points=30: ["q"])
    eng = Engagement(name="t")
    eng.add_findings(InjectionFuzzCheck().run(_ctx(Site())))
    titles = sorted(f.title for f in eng.findings)
    assert titles == ["Reflected XSS in parameter 'q'",
                      "SQL injection (error-based) in parameter 'q'"]


def test_third_party_findings_still_merge_across_tools():
    a = Finding(asset=ASSET, title="X-Frame-Options missing", severity=Severity.LOW,
                category="A05:2021", location="/", source_tools=["tool-a"])
    b = Finding(asset=ASSET, title="Clickjacking: no X-Frame-Options", severity=Severity.MEDIUM,
                category="A05:2021", location="/", source_tools=["tool-b"])
    eng = Engagement(name="t")
    eng.add_findings([a, b])
    assert len(eng.findings) == 1
    assert eng.findings[0].source_tools == ["tool-a", "tool-b"]


# ---------------------------------------------------------------- upgrade path
def _old_merged_record():
    """What an earlier version saved: .env with the backup folded into it."""
    return Finding(asset=ASSET, title="Exposed environment file (.env)", severity=Severity.HIGH,
                   category="A05:2021", location="response", source_tools=["corvex-checks"])


def _fresh():
    return [f for f in InfoDisclosureCheck().run(_ctx(EXPOSED)) if f.title != "Exposed .git repository"]


def test_engagement_upgrade_keeps_old_record_and_adds_the_lost_one():
    old = _old_merged_record()
    eng = Engagement(name="t", findings=[old])
    eng.add_findings(_fresh())
    assert len(eng.findings) == 2
    env = next(f for f in eng.findings if f.title.startswith("Exposed environment"))
    assert env.id == old.id and env.rule_id            # same record, now with a rule id
    assert any(f.title == "Backup file accessible" for f in eng.findings)


def test_retest_after_upgrade_persists_old_and_reports_the_lost_one_as_new():
    old = _old_merged_record()
    merged, counts = merge_retest([old], _fresh())
    assert counts == {"new": 1, "persisting": 1, "fixed": 0}
    env = next(f for f in merged if f.title.startswith("Exposed environment"))
    assert env.id == old.id


def test_scheduled_diff_after_upgrade():
    d = diff_findings([_old_merged_record()], _fresh())
    assert [f.title for f in d.new] == ["Backup file accessible"]
    assert len(d.persisting) == 1 and d.fixed == []


def test_alerts_do_not_refire_for_findings_open_before_the_upgrade():
    old = _old_merged_record()
    fresh = _fresh()
    cfg = AlertConfig(min_severity="medium", only_internet_facing=False)
    events = evaluate_exposure_alerts(fresh, cfg, prev_keys=[old.dedup_key])
    assert [e.get("title") for e in events] == ["Backup file accessible"]


def test_posture_trend_does_not_count_rekeyed_findings():
    old = _old_merged_record()
    env = next(f for f in _fresh() if f.title.startswith("Exposed environment"))
    snaps = [{"ts": "2026-11-01", "open_keys": [old.dedup_key]},
             {"ts": "2026-12-01", "open_keys": [env.dedup_key],
              "open_legacy": {env.dedup_key: env.legacy_dedup_key}}]
    last = trend_series(snaps)["points"][-1]
    assert (last["new"], last["resolved"]) == (0, 0)
    # the backup the old record hid shares the old key: it counts as new, once
    backup = next(f for f in _fresh() if f.title == "Backup file accessible")
    snaps[1]["open_keys"].append(backup.dedup_key)
    snaps[1]["open_legacy"][backup.dedup_key] = backup.legacy_dedup_key
    last = trend_series(snaps)["points"][-1]
    assert (last["new"], last["resolved"]) == (1, 0)
