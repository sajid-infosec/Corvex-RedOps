"""Stage 2 of the console redesign (Sajid, 2 Dec 2026): a Findings page across every
engagement, a page for one finding, and an Overview that says what to do next.

Before, findings could only be seen one engagement at a time (the engagement dashboard),
no page showed one finding's proof, fix and ranking, and the Overview showed counts and a
donut but not what needed doing.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.models import Asset, Engagement, Finding, FindingStatus, Scope, Severity
from pentestiq.models.enums import AssetType, ValidationResult
from pentestiq.models.finding import CVSS, Evidence, Validation
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _f(title, sev, ident="shop.acme.example", atype=AssetType.WEB, **kw):
    return Finding(asset=Asset(type=atype, identifier=ident), title=title, severity=sev, **kw)


@pytest.fixture
def ctx(tmp_path):
    db = str(tmp_path / "t.db")
    store = SqliteEngagementStore(db)
    auth = AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600)
    c = TestClient(create_app(store=store, auth=auth,
                              config=AppConfig(data_dir=str(tmp_path), intel_offline=True)))

    def account(name):
        r = c.post("/auth/register", json={"tenant_name": name, "username": name,
                                           "password": "starting-pass-1"})
        assert r.status_code == 201, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}, r.json()["tenant_id"]

    h, tid = account("ana")
    sqli = _f("SQL injection in the product id", Severity.CRITICAL, category="A03:2021",
              references=["CWE-89"], location="GET /products?id=", status=FindingStatus.VALIDATED,
              cvss=CVSS(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", base_score=9.8),
              remediation="Use parameterised queries for the product lookup.\nReject non-numeric ids.",
              evidence=[Evidence(type="http", ref="GET /products?id=7%20AND%201=2", description="false condition: 1,204 bytes")],
              validation=Validation(attempted=True, result=ValidationResult.CONFIRMED,
                                    notes="Three of three runs agree."))
    hsts = _f("Strict-Transport-Security header missing", Severity.LOW, ident="portal.acme.example",
              category="A05:2021")
    noise = _f("Reflected input (not exploitable)", Severity.HIGH, status=FindingStatus.FALSE_POSITIVE)
    fixed = _f("Old TLS", Severity.MEDIUM, status=FindingStatus.REMEDIATED)
    acme = Engagement(name="Acme Corp", scope=Scope(name="acme"))
    acme.add_findings([sqli, hsts, noise, fixed])
    a = store.create(tid, acme, status="completed")
    log4 = _f("Log4Shell in the edge gateway (CVE-2021-44228)", Severity.HIGH, ident="vpn.halden.example",
              atype=AssetType.INFRA, references=["CVE-2021-44228"], location="443/tcp")
    ver = _f("Server version disclosed", Severity.INFO, ident="vpn.halden.example", atype=AssetType.INFRA)
    halden = Engagement(name="Halden Health", scope=Scope(name="halden"))
    halden.add_findings([log4, ver])
    b = store.create(tid, halden, status="completed")
    # another workspace's findings never show
    _, other = account("ben")
    theirs = Engagement(name="Not yours", scope=Scope(name="x"))
    theirs.add_findings([_f("Their finding", Severity.CRITICAL)])
    store.create(other, theirs, status="completed")
    ids = {"acme": a.id, "halden": b.id, "sqli": sqli.id, "hsts": hsts.id, "log4": log4.id}
    return c, h, ids


# ---------------------------------------------------------------- GET /findings
def test_findings_lists_the_open_findings_of_every_engagement_in_the_workspace(ctx):
    c, h, _ = ctx
    d = c.get("/findings", headers=h).json()
    titles = {r["title"] for r in d["findings"]}
    assert titles == {"SQL injection in the product id", "Strict-Transport-Security header missing",
                      "Log4Shell in the edge gateway (CVE-2021-44228)", "Server version disclosed"}
    assert {r["engagement"] for r in d["findings"]} == {"Acme Corp", "Halden Health"}


def test_findings_are_ranked_and_say_what_is_proven_and_known_exploited(ctx):
    c, h, ids = ctx
    rows = c.get("/findings", headers=h).json()["findings"]
    assert rows[0]["id"] == ids["log4"] and rows[0]["kev"] is True and rows[0]["proven"] is False
    assert [r["prp"] for r in rows] == sorted((r["prp"] for r in rows), reverse=True)
    sqli = next(r for r in rows if r["id"] == ids["sqli"])
    assert sqli["proven"] is True and sqli["kev"] is False and sqli["engagement_id"] == ids["acme"]
    assert sqli["cvss"] == 9.8 and sqli["cwe"] == "CWE-89" and sqli["location"] == "GET /products?id="
    assert sqli["asset"] == {"type": "web", "identifier": "shop.acme.example", "label": None}
    assert sqli["severity"] == "critical" and sqli["label"]


def test_findings_summary_feeds_the_overview(ctx):
    c, h, ids = ctx
    d = c.get("/findings", headers=h).json()
    assert d["summary"] == {"open": 4, "proven": 1, "kev": 1, "kev_unproven": 1, "fixed": 1,
                            "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 1}}
    engs = {e["name"]: e for e in d["engagements"]}
    assert engs["Acme Corp"] == {"id": ids["acme"], "name": "Acme Corp", "status": "completed",
                                 "open": 2, "proven": 1, "retested": False,
                                 "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0},
                                 "updated_at": engs["Acme Corp"]["updated_at"]}
    assert engs["Halden Health"]["open"] == 2 and engs["Halden Health"]["proven"] == 0


def test_findings_needs_a_signed_in_user(ctx):
    c, _, _ = ctx
    assert c.get("/findings").status_code == 401


# ---------------------------------------------------------------- one finding
def test_one_finding_with_its_proof_fix_ranking_and_asset(ctx):
    c, h, ids = ctx
    d = c.get(f"/engagements/{ids['acme']}/findings/{ids['sqli']}", headers=h).json()
    f = d["finding"]
    assert f["title"] == "SQL injection in the product id" and f["status"] == "validated"
    assert f["evidence"][0]["ref"] == "GET /products?id=7%20AND%201=2"
    assert f["validation"]["notes"] == "Three of three runs agree."
    assert d["fix_steps"] == ["Use parameterised queries for the product lookup.", "Reject non-numeric ids."]
    assert d["engagement"] == {"id": ids["acme"], "name": "Acme Corp", "status": "completed"}
    assert d["priority"]["prp"] > 0 and d["priority"]["factors"] and d["priority"]["kev"] is False
    assert d["rank"] == {"position": 1, "of": 2} and d["same_asset"] == 0
    assert d["sla"]["state"]


def test_a_finding_from_another_engagement_or_workspace_is_not_found(ctx):
    c, h, ids = ctx
    assert c.get(f"/engagements/{ids['halden']}/findings/{ids['sqli']}", headers=h).status_code == 404
    assert c.get(f"/engagements/{ids['acme']}/findings/nope", headers=h).status_code == 404
    assert c.get(f"/engagements/nope/findings/{ids['sqli']}", headers=h).status_code == 404


# ---------------------------------------------------------------- the console
def _section(view):
    m = re.search(r'<section class="view(?: on)?" id="v-%s">(.*?)</section>' % view, HTML, re.S)
    assert m, f"no v-{view} section"
    return m.group(1)


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_the_menu_has_a_findings_page_under_assess():
    nav = HTML.split('<nav class="nav" id="nav">', 1)[1].split("</nav>", 1)[0]
    assess = nav.split('<div class="grp">Assess</div>', 1)[1].split('<div class="grp">', 1)[0]
    assert 'data-view="findings" onclick="showView(\'findings\')"' in assess
    assert re.search(r'VTITLE=\{[^}]*findings:"Findings"', SCRIPT)
    assert 'if(v==="findings")loadFindings()' in _function("showView")


def test_findings_page_filters_by_severity_proof_engagement_and_text():
    page = _section("findings")
    for i in ("fx_title", "fx_sev", "fx_proof", "fx_eng", "fx_q", "fx_table"):
        assert f'id="{i}"' in page, i
    for st in ("all", "proven", "unproven", "kev"):
        assert f'data-proof="{st}"' in page, st
    load = _function("loadFindings")
    assert 'api("/findings")' in load
    assert "openFinding(" in _function("renderFindings")


def test_finding_page_shows_proof_fix_history_ranking_and_asset():
    page = _section("finding")
    for i in ("fd_badges", "fd_title", "fd_loc", "fd_tabs", "fd_body", "fd_why", "fd_asset", "fd_eng"):
        assert f'id="{i}"' in page, i
    for t in ("proof", "fix", "history"):
        assert f'data-tab="{t}"' in page, t
    load = _function("openFinding")
    assert 'api("/engagements/"+eid+"/findings/"+fid)' in load and 'showView("finding")' in load


def test_engagement_rows_open_the_finding_page():
    assert "openFinding(" in _function("findingsTable")


def test_overview_says_what_to_do_next_and_shows_every_finding():
    ov = _section("overview")
    for i in ("ov_title", "ov_next", "ov_tiles", "ov_proof", "ov_path_card", "ov_path", "ov_top", "ov_engs"):
        assert f'id="{i}"' in ov, i
    load = _function("loadOverview")
    assert 'api("/findings")' in load and "renderNext(" in load and "renderTiles(" in load
    assert '"/attack-path"' in _function("loadOverviewPath")
    nxt = _function("renderNext")
    for case in ("kev_unproven", "proven", "running"):
        assert case in nxt, case
