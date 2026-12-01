"""L-12: network port-scan reports can be imported, and an unrecognised file
says which formats are accepted.

Baseline (19 Nov): no importer took the XML report of a port and service scan,
and the error ("could not detect a format; pass importer=<name>") did not say
which names exist. Imported services go through the native scanner's offline
analysis, so they get the same open-port records and version-to-CVE matching
as a live scan, and nothing is sent to the hosts.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.ingest import import_findings, list_importers
from pentestiq.models import AssetType
from pentestiq.reporting.model import ENGINE_LABELS
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

FIX = Path(__file__).parent / "fixtures"


def _accepted():
    # read at call time: other tests may register importers of their own
    return ", ".join(sorted(i["name"] for i in list_importers()))


def _scan(*hosts):
    return ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" args="-sV">'
            + "".join(hosts) + "</nmaprun>").encode()


def _host(ip, ports, hostname=None, state="up", os=None):
    names = f'<hostnames><hostname name="{hostname}" type="PTR"/></hostnames>' if hostname else ""
    osm = f'<os><osmatch name="{os}" accuracy="95"/></os>' if os else ""
    return (f'<host><status state="{state}"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<address addr="00:11:22:33:44:55" addrtype="mac"/>{names}<ports>{ports}</ports>{osm}</host>')


def _port(n, svc, state="open", proto="tcp"):
    return f'<port protocol="{proto}" portid="{n}"><state state="{state}"/>{svc}</port>'


def test_sample_report_is_detected_by_content_and_analysed():
    r = import_findings((FIX / "nmap_sample.xml").read_bytes(), filename="scan.xml", prioritize=False)
    assert r.importer == "nmap" and not r.warnings
    titles = {f.title: f for f in r.findings}
    assert set(titles) == {"Open port 22/tcp — ssh (OpenSSH 8.2p1)", "Open port 23/tcp — telnet",
                           "Open port 80/tcp — http (nginx 1.18.0)",
                           "OpenSSH 8.2p1 — 4 known CVE(s)", "nginx 1.18.0 — 3 known CVE(s)"}
    assert titles["Open port 23/tcp — telnet"].severity.value == "low"       # clear-text login
    cve = titles["nginx 1.18.0 — 3 known CVE(s)"]
    assert cve.location == "80/tcp" and any("CVE-2021-23017" in x for x in cve.references)
    f = r.findings[0]
    assert f.asset.identifier == "10.0.0.5" and f.asset.type == AssetType.INFRA
    # credited to the import (shown with a neutral label), not to a live scan
    assert all(x.source_tools == ["nmap"] for x in r.findings)
    assert "nmap" not in ENGINE_LABELS["nmap"].lower()


def test_distribution_builds_are_tentative_and_closed_ports_hosts_down_skipped():
    data = _scan(
        _host("10.0.0.7", _port(22, '<service name="ssh" product="OpenSSH" version="7.2p2 Ubuntu 4ubuntu2.8" '
                                    'extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"/>')
              + _port(3306, '<service name="mysql"/>', state="filtered"),
              hostname="db.corp.test", os="Linux 4.15"),
        _host("10.0.0.8", _port(80, '<service name="http"/>', state="closed"), state="down"))
    r = import_findings(data, prioritize=False)
    cats = {f.category for f in r.findings}
    assert "vulnerable-service-tentative" in cats
    assert {f.asset.identifier for f in r.findings} == {"10.0.0.7"}
    assert not any("3306" in (f.location or "") for f in r.findings)
    a = r.findings[0].asset
    assert a.label == "db.corp.test"
    assert a.metadata["netscan"]["os_guess"] == "Linux 4.15"
    assert a.metadata["netscan"]["services"][0]["info"] == "Ubuntu 4ubuntu2.8 Ubuntu Linux; protocol 2.0"


def test_entity_declarations_are_refused():
    evil = (b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x "y">]><nmaprun>'
            b'<host><address addr="10.0.0.1" addrtype="ipv4"/><ports/></host></nmaprun>')
    r = import_findings(evil, importer="nmap", prioritize=False)
    assert r.imported_count == 0 and "entity" in r.warnings[0].lower()


def test_unrecognised_files_list_the_accepted_importers():
    assert "nmap" in _accepted()
    with pytest.raises(ValueError) as e:
        import_findings(b"<inventory/>", filename="hosts.bin")
    assert str(e.value).endswith("Accepted: " + _accepted())
    with pytest.raises(ValueError) as e:
        import_findings(b"x", importer="nope")
    assert _accepted() in str(e.value)


def test_api_import_of_a_port_scan(tmp_path):
    db = str(tmp_path / "t.db")
    app = create_app(store=SqliteEngagementStore(db),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                     config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    H = {"Authorization": "Bearer " + c.post("/auth/login", json={
        "username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]}
    assert "nmap" in [i["name"] for i in c.get("/ingest/importers", headers=H).json()]
    r = c.post("/engagements/ingest", headers=H,
               files={"file": ("scan.xml", (FIX / "nmap_sample.xml").read_bytes(), "text/xml")})
    assert r.status_code == 201, r.text
    bad = c.post("/engagements/ingest", headers=H, files={"file": ("x.bin", b"<inventory/>", "text/xml")})
    assert bad.status_code == 422 and "Accepted: " in bad.json()["detail"]
