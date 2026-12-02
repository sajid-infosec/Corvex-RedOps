"""Threat-informed prioritization: fixes from a live check on 2 Dec 2026.

* The console in the Docker image can't write to the installed package, where the refreshed
  known-exploited (KEV) catalogue and the EPSS cache were kept: every refresh failed and the
  console ranked with the bundled 45-entry seed (the live catalogue has 1,810 entries). Two
  CVEs of the test dependency scan were known-exploited; the seed knew neither.
* EPSS was asked one CVE at a time: 127 s for the 188 CVEs of that scan, 1.2 s in batches.
  Scores were cached forever (EPSS changes daily) and a CVE without a score was asked again
  on every lookup.
"""
from __future__ import annotations

import io
import json
import time
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

import pentestiq.intel.threat_intel as T
from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.config import AppConfig
from pentestiq.models import Asset, AssetType, Finding, Severity
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore

KEV_CVE = "CVE-2023-4863"
KEV_DOC = {"catalogVersion": "2026.11.30", "vulnerabilities": [
    {"cveID": KEV_CVE, "vulnerabilityName": "Google Chromium WebP Heap-Based Buffer Overflow",
     "knownRansomwareCampaignUse": "Unknown"}]}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeNet:
    """Stands in for the KEV and EPSS services; counts the requests."""

    def __init__(self, scores=None):
        self.scores = scores or {}
        self.epss_calls = []

    def __call__(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "known_exploited" in url:
            return _Resp(json.dumps(KEV_DOC).encode())
        if "epss" in url:
            cves = parse_qs(urlparse(url).query)["cve"][0].split(",")
            self.epss_calls.append(cves)
            rows = [{"cve": c, "epss": str(self.scores[c]), "percentile": "0.9"} for c in cves if c in self.scores]
            return _Resp(json.dumps({"data": rows}).encode())
        raise OSError("no route")


@pytest.fixture
def net(monkeypatch):
    n = FakeNet({f"CVE-2024-{i:05d}": i / 1000 for i in range(1, 250)} | {KEV_CVE: 0.94})
    monkeypatch.setattr(T.urllib.request, "urlopen", n)
    return n


def test_refreshed_catalogue_goes_to_the_data_directory(tmp_path, monkeypatch, net):
    pkg = tmp_path / "package-data"
    pkg.mkdir()
    pkg.chmod(0o555)                                  # read-only, like the image's /app
    monkeypatch.setattr(T, "_KEV_CACHE", pkg / "kev_catalog.json")
    monkeypatch.setattr(T, "_EPSS_CACHE", pkg / "epss_cache.json")
    data = tmp_path / "data" / "intel"
    ti = T.ThreatIntel(offline=False, cache_dir=data)
    assert ti.refresh_kev()["ok"] is True
    assert (data / "kev_catalog.json").is_file()
    again = T.ThreatIntel(offline=True, cache_dir=data)
    assert again.info()["kev_source"] == "cisa" and again.kev(KEV_CVE)
    assert T.kev_catalog_path(data) == data / "kev_catalog.json"
    pkg.chmod(0o755)


def test_console_keeps_its_intel_in_the_data_directory(tmp_path, monkeypatch, net):
    monkeypatch.setenv("CORVEX_INTEL_OFFLINE", "0")
    db = str(tmp_path / "c.db")
    app = create_app(store=SqliteEngagementStore(db),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                     config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    tok = c.post("/auth/login", json={"username": "pentestiq", "password": "p3nt3st!q-admin"}).json()["token"]
    H = {"Authorization": "Bearer " + tok}
    assert c.post("/intel/refresh", headers=H).json()["ok"] is True
    assert (tmp_path / "intel" / "kev_catalog.json").is_file()
    assert c.get("/intel/status", headers=H).json()["kev_source"] == "cisa"


def test_epss_is_asked_in_batches_and_misses_are_remembered(tmp_path, net):
    ti = T.ThreatIntel(offline=False, cache_dir=tmp_path)
    cves = [f"CVE-2024-{i:05d}" for i in range(1, 250)] + ["CVE-2099-0001"]       # the last has no score
    a = Asset(type=AssetType.CODEBASE, identifier="requirements.txt")
    fs = [Finding(asset=a, title=f"pkg — {c}", category="A06:2021", severity=Severity.HIGH,
                  location=c, references=[c], source_tools=["osv"]) for c in cves]
    assert ti.prefetch(fs) == 250
    assert [len(x) for x in net.epss_calls] == [100, 100, 50]                   # was 250 requests
    pr = [ti.priority(f) for f in fs]
    assert len(net.epss_calls) == 3                                           # scoring asks nothing more
    assert pr[0]["epss"] == 0.001 and pr[-1]["epss"] is None
    assert ti.epss("CVE-2099-0001") is None and len(net.epss_calls) == 3     # a miss isn't re-asked
    assert ti.prefetch(fs) == 0


def test_epss_scores_expire(tmp_path, net, monkeypatch):
    ti = T.ThreatIntel(offline=False, cache_dir=tmp_path)
    assert ti.epss(KEV_CVE)["score"] == 0.94 and len(net.epss_calls) == 1
    assert ti.epss(KEV_CVE)["score"] == 0.94 and len(net.epss_calls) == 1
    later = time.time() + T.EPSS_MAX_AGE_S + 60
    monkeypatch.setattr(T.time, "time", lambda: later)
    net.scores[KEV_CVE] = 0.5
    assert ti.epss(KEV_CVE)["score"] == 0.5 and len(net.epss_calls) == 2     # was cached for good
    # offline, an old score still beats none
    off = T.ThreatIntel(offline=True, cache_dir=tmp_path)
    assert off.epss(KEV_CVE)["score"] == 0.5


