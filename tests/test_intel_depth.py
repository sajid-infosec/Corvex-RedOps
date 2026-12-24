"""P2-12 Intel — depth: live open-source-vulnerability supplement, exploit-module
flag preservation across a catalogue refresh, CPE-based CVE matching, and the
offline KEV/EPSS seeds.

All deterministic and network-free. The live lookup path is exercised with an
injected client backed by a fake fetch (never a real socket); the catalogue
refresh patches urlopen. Nothing here needs @pytest.mark.live.
"""
from __future__ import annotations

import io
import json
from urllib.parse import parse_qs, urlparse

import pentestiq.intel.threat_intel as T
import pentestiq.intel.exploit_intel as E
from pentestiq.intel import (ExploitIntel, ThreatIntel, ServiceCVEMatcher,
                             parse_cpe, find_cpe, enrich_finding_services)
from pentestiq.sca.osv import OSVClient
from pentestiq.models import Finding, Asset, Severity
from pentestiq.models.enums import AssetType


# ---- helpers ------------------------------------------------------------
class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_osv(counter, cve="CVE-2024-99999", fixed="1.21.0"):
    """An OSVClient backed by a fake fetch. The first component in a batch gets one
    advisory aliased to `cve`; detail lookups return that CVE + a fix range.
    `counter[0]` counts HTTP calls (querybatch + detail)."""
    def fetch(url, payload=None):
        counter[0] += 1
        if url.endswith("/v1/querybatch"):
            return {"results": [({"vulns": [{"id": "GHSA-fake-0001"}]} if i == 0 else {})
                                for i, _ in enumerate(payload["queries"])]}
        if "/v1/vulns/" in url:
            return {"id": "GHSA-fake-0001", "aliases": [cve],
                    "summary": "advisory for " + cve,
                    "affected": [{"ranges": [{"type": "ECOSYSTEM",
                                  "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}
        return {}
    return OSVClient(offline=False, fetch=fetch)


def _online(monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "0")
    monkeypatch.setenv("CORVEX_INTEL_OFFLINE", "0")


def _f(title, sev=Severity.INFO, **kw):
    return Finding(asset=Asset(type=AssetType.INFRA, identifier="10.0.0.5"),
                   title=title, severity=sev, **kw)


# ======================================================================
# BUG 1 — the live open-source-vulnerability lookup is actually queried
# ======================================================================
def test_osv_supplement_merges_into_enrichment(monkeypatch):
    _online(monkeypatch)
    cnt = [0]
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False, osv=_fake_osv(cnt))
    out = m.enrich("nginx", "1.18.0")
    cves = {c["cve"] for c in out}
    assert "CVE-2021-23017" in cves            # curated seed match (deterministic base)
    assert "CVE-2024-99999" in cves            # live CVE actually queried and merged
    assert cnt[0] >= 1                         # the client was genuinely called
    row = next(c for c in out if c["cve"] == "CVE-2024-99999")
    assert row["source"] == "public-vulnerability-database"   # anonymized, no DB name
    assert "prp" in row                        # enriched through the shared PRP pipeline


def test_live_cves_flow_into_finding_enrichment(monkeypatch):
    _online(monkeypatch)
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False, osv=_fake_osv([0]))
    f = _f("Service banner nginx 1.18.0")
    enrich_finding_services(f, m)
    refs = set(f.references or [])
    assert "CVE-2021-23017" in refs and "CVE-2024-99999" in refs   # seed + live both attached


def test_osv_not_queried_when_matcher_offline(monkeypatch):
    # offline => zero network, even with a client injected
    cnt = [0]
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=True, osv=_fake_osv(cnt))
    out = m.enrich("nginx", "1.18.0")
    assert cnt[0] == 0
    assert {c["cve"] for c in out} == {"CVE-2021-23017"}          # seed only


def test_osv_gated_by_env_offline_flag(monkeypatch):
    # PENTESTIQ_INTEL_OFFLINE must be honored even when offline=False is passed
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    monkeypatch.setenv("CORVEX_INTEL_OFFLINE", "1")
    cnt = [0]
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False, osv=_fake_osv(cnt))
    m.enrich("nginx", "1.18.0")
    assert cnt[0] == 0


def test_osv_respects_per_run_call_budget(monkeypatch):
    _online(monkeypatch)
    cnt = [0]
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False,
                          osv=_fake_osv(cnt), osv_budget=2)
    for i in range(5):                         # 5 distinct products, budget of 2
        m.enrich("ghost%d" % i, "1.0")
    assert m._osv_calls == 2


def test_osv_degrades_gracefully_on_network_error(monkeypatch):
    _online(monkeypatch)

    def boom(url, payload=None):
        raise TimeoutError("timeout")
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False,
                          osv=OSVClient(offline=False, fetch=boom))
    out = m.enrich("nginx", "1.18.0")          # must not raise
    assert {c["cve"] for c in out} == {"CVE-2021-23017"}          # seed only, no crash


def test_osv_client_autoconstructed_online_but_not_offline(monkeypatch):
    _online(monkeypatch)
    m = ServiceCVEMatcher(intel=ThreatIntel(offline=True), offline=False)   # nothing injected
    assert m._osv_client() is not None         # production path queries for real
    assert ServiceCVEMatcher(offline=True)._osv_client() is None            # offline => none


# ======================================================================
# BUG 2 — exploit "module available" flag preserved across a refresh
# ======================================================================
def test_exploit_module_flag_not_downgraded_by_catalogue_entry():
    # A refreshed catalogue row carries no module column (msf False). Merged against a
    # known module-flagged exploit for the same (source, edb_id) it must NOT clear the
    # flag — in EITHER order. (Before the fix the duplicate was dropped, so the flag
    # survived only if the module entry happened to load first.)
    cat = {"source": "exploit-db", "edb_id": "50383", "msf": False, "verified": True,
           "name": "catalogue", "type": "webapps", "platform": "multiple",
           "url": "https://example/50383"}
    mod = dict(cat, msf=True, name="module")

    ei = ExploitIntel(offline=True)
    ei._index = {}
    ei._add("CVE-2021-41773", cat)             # catalogue first
    ei._add("CVE-2021-41773", mod)             # module overlay second
    av = ei.availability("CVE-2021-41773")
    assert av["msf"] is True and av["maturity"] == "weaponized"

    ei2 = ExploitIntel(offline=True)
    ei2._index = {}
    ei2._add("CVE-2021-41773", mod)            # module first
    ei2._add("CVE-2021-41773", cat)            # catalogue second
    av2 = ei2.availability("CVE-2021-41773")
    assert av2["msf"] is True and av2["maturity"] == "weaponized"


def test_exploit_module_flag_survives_full_refresh(tmp_path, monkeypatch):
    CSV = (
        "id,file,description,date_published,author,type,platform,port,date_added,"
        "date_updated,verified,codes,aliases,screenshot_url,application_url,source_url\n"
        # re-lists the seed's weaponized CVE (catalogue has no module column) + a new CVE
        "50383,exploits/x/50383.py,Fresh Apache 2.4.49 Traversal,2021-10-01,a,webapps,"
        "multiple,,2021-10-01,2021-10-01,1,CVE-2021-41773,,,,\n"
        "77777,exploits/x/77777.py,Brand new remote,2026-01-01,b,remote,linux,,"
        "2026-01-01,2026-01-01,1,CVE-2026-00001,,,,\n"
    )
    ei = ExploitIntel(offline=False, cache_dir=tmp_path)
    assert ei.availability("CVE-2021-41773")["maturity"] == "weaponized"
    monkeypatch.setattr(E.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(CSV.encode()))
    assert ei.refresh()["ok"] is True
    av = ei.availability("CVE-2021-41773")
    assert av["msf"] is True and av["maturity"] == "weaponized"   # flag preserved
    assert ei.availability("CVE-2026-00001")["available"] is True  # fresh catalogue ingested


# ======================================================================
# ENRICH — CPE-based CVE matching (more precise than banner parsing)
# ======================================================================
def test_parse_cpe_formats():
    assert parse_cpe("cpe:2.3:a:openbsd:openssh:7.6p1:*:*:*:*:*:*:*") == ("openssh", "7.6p1")
    assert parse_cpe("cpe:2.3:a:openbsd:openssh:7.6:p1:*:*:*:*:*:*") == ("openssh", "7.6p1")
    assert parse_cpe("cpe:/a:apache:http_server:2.4.29") == ("apache", "2.4.29")
    assert parse_cpe("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*") == ("nginx", "1.18.0")


def test_parse_cpe_rejects_wildcard_and_unknown():
    assert parse_cpe("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*") is None     # no concrete version
    assert parse_cpe("cpe:2.3:a:acme:unknownthing:1.0:*:*:*:*:*:*:*") is None
    assert parse_cpe("not a cpe at all") is None
    assert parse_cpe("") is None


def test_match_cpe_is_precise():
    m = ServiceCVEMatcher()
    cves = {c["cve"] for c in m.match_cpe("cpe:2.3:a:openbsd:openssh:7.6p1:*:*:*:*:*:*:*")}
    assert "CVE-2018-15473" in cves            # fixed 7.7 -> 7.6p1 vulnerable
    assert m.match_cpe("cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*") == []   # out of range


def test_find_cpe_in_text():
    assert find_cpe("asset tagged cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:* here") \
        == ("apache", "2.4.49")
    assert find_cpe("no cpe here") is None


def test_cpe_preferred_in_finding_enrichment():
    m = ServiceCVEMatcher()                    # offline (conftest) => seed-only, deterministic
    f = _f("Detected software", references=["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"])
    cves = enrich_finding_services(f, m)
    assert any(c["cve"] == "CVE-2021-41773" for c in cves)
    assert "CVE-2021-41773" in (f.references or [])


# ======================================================================
# ENRICH — extended offline KEV + EPSS seed data
# ======================================================================
def test_kev_seed_extended_with_high_value_entries():
    ti = ThreatIntel(offline=True)
    assert ti.info()["kev_entries"] >= 60                 # extended well past the old ~45
    assert ti.kev("CVE-2022-41082")                        # ProxyNotShell (newly seeded)
    assert ti.kev("CVE-2023-42793")["ransomware"] is True  # TeamCity, ransomware use
    assert ti.kev("CVE-2024-23897")["ransomware"] is False


def test_epss_offline_seed_supplies_high_value_scores():
    ti = ThreatIntel(offline=True)
    assert ti.info()["epss_seeded"] >= 20
    s = ti.epss("CVE-2021-44228")                          # seeded -> available air-gapped
    assert s and s["score"] >= 0.9 and 0.0 <= s["percentile"] <= 1.0
    assert ti.epss("CVE-2099-0001") is None                # unseeded -> none offline


def test_offline_epss_seed_feeds_prp():
    ti = ThreatIntel(offline=True)
    f = _f("Apache Struts RCE CVE-2017-5638", sev=Severity.MEDIUM, references=["CVE-2017-5638"])
    p = ti.priority(f)
    assert p["epss"] is not None
    assert any("EPSS" in fac["factor"] for fac in p["factors"])   # transparent factor, offline


def test_epss_live_supersedes_seed(monkeypatch, tmp_path):
    def fake(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        cves = parse_qs(urlparse(url).query)["cve"][0].split(",")
        return _Resp(json.dumps({"data": [{"cve": c, "epss": "0.111", "percentile": "0.222"}
                                           for c in cves]}).encode())
    monkeypatch.setattr(T.urllib.request, "urlopen", fake)
    ti = ThreatIntel(offline=False, cache_dir=tmp_path)
    s = ti.epss("CVE-2021-44228")              # seeded 0.975, but a fresh live score wins
    assert s["score"] == 0.111
