"""Dependency scan: fixes from a live run on 2 Dec 2026 (two made-up dependency files pinned
to old releases, checked against the public advisory database).

* "Upgrade django to 1.11.22 or later" for Django 2.2.0: the fix version was the last one
  listed in the advisory, whatever release line the installed version is on.
* 281 findings for 154 issues: the same CVE came back as a PyPI-database record (no
  severity, so reported as info) and as a GitHub-database record (with a severity).
* 3.5 minutes for seven packages: each advisory's details were fetched one after another.
"""
from __future__ import annotations

import threading
import time

from pentestiq.models import Severity
from pentestiq.sca import scan_dependencies
from pentestiq.sca.osv import OSVClient, _fixed_for
from pentestiq.sca.parsers import Component

DJANGO = Component("django", "2.2.0", "PyPI")


def _aff(*ranges, name="django"):
    return [{"package": {"name": name, "ecosystem": "PyPI"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}, {"fixed": b}]}]} for a, b in ranges]


def test_fix_version_is_on_the_installed_release_line():
    # CVE-2019-12781 as the database lists it: newest line first, the old 1.11 line last
    doc = {"affected": _aff(("2.2", "2.2.3"), ("2.0", "2.1.10"), ("0", "1.11.22"))}
    assert _fixed_for(doc, DJANGO) == "2.2.3"                       # was 1.11.22, a downgrade
    doc = {"affected": _aff(("2.2", "2.2.28"), ("3.2", "3.2.13"), ("4.0", "4.0.4"))}
    assert _fixed_for(doc, DJANGO) == "2.2.28"                      # was 4.0.4
    # one affected entry with several ranges, events out of order
    doc = {"affected": [{"package": {"name": "django"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"fixed": "3.0.7"}, {"introduced": "3.0"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.2"}, {"fixed": "2.2.13"}]}]}]}
    assert _fixed_for(doc, DJANGO) == "2.2.13"


def test_fix_version_edge_cases():
    npm = Component("lodash", "4.17.15", "npm")
    doc = {"affected": _aff(("0", "4.17.19"), ("4.17.20-beta.1", "4.17.21"), name="lodash")}
    assert _fixed_for(doc, npm) == "4.17.19"
    # installed version outside every listed range: the lowest fix above it
    doc = {"affected": _aff(("3.0", "3.0.7"), ("4.0", "4.0.4"))}
    assert _fixed_for(doc, DJANGO) == "3.0.7"
    # nothing above it: no fix to suggest, never a downgrade
    doc = {"affected": _aff(("0", "1.11.22"))}
    assert _fixed_for(doc, DJANGO) is None
    # odd version strings never break the scan
    doc = {"affected": _aff(("0", "a.b~weird"), name="x")}
    assert _fixed_for(doc, Component("x", "?", "PyPI")) == "a.b~weird"


def _db(docs, delay=0.0):
    calls = []
    lock = threading.Lock()

    def fetch(url, payload=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": i} for i in docs]} for _ in payload["queries"]]}
        time.sleep(delay)
        with lock:
            calls.append(url)
        return docs[url.rsplit("/", 1)[1]]
    return fetch, calls


def test_one_finding_per_issue_with_the_rated_record_kept():
    docs = {
        "PYSEC-2019-10": {"id": "PYSEC-2019-10", "aliases": ["CVE-2019-12781", "GHSA-6c7v-2f49-8h26"],
                          "affected": _aff(("2.2", "2.2.3")), "references": [{"url": "https://pysec.example/10"}]},
        "GHSA-6c7v-2f49-8h26": {"id": "GHSA-6c7v-2f49-8h26", "aliases": ["CVE-2019-12781"],
                                "summary": "Incorrect HTTP detection with reverse-proxy",
                                "database_specific": {"severity": "MODERATE"},
                                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}],
                                "affected": _aff(("2.2", "2.2.3")), "references": [{"url": "https://ghsa.example/6c7v"}]},
        "GHSA-other": {"id": "GHSA-other", "aliases": ["CVE-2020-1"], "database_specific": {"severity": "HIGH"},
                       "affected": _aff(("2.2", "2.2.13"))},
    }
    fetch, _ = _db(docs)
    res = scan_dependencies("django==2.2.0\n", filename="requirements.txt", osv=OSVClient(fetch=fetch))
    assert len(res.findings) == 2                                    # was 3, one of them "info"
    f = next(f for f in res.findings if "CVE-2019-12781" in f.title)
    assert f.severity == Severity.MEDIUM and "2.2.3" in f.remediation
    assert {"https://pysec.example/10", "https://ghsa.example/6c7v"} <= set(f.references)
    v = next(v for v in res.vulns if v.id == "GHSA-6c7v-2f49-8h26")
    assert "PYSEC-2019-10" in v.aliases and v.cvss_vector.startswith("CVSS:3.1")
    assert len(res.sbom.get("vulnerabilities", [])) == 2


def test_advisory_details_are_fetched_at_the_same_time():
    docs = {f"GHSA-{i:04d}": {"id": f"GHSA-{i:04d}", "database_specific": {"severity": "LOW"},
                              "affected": _aff(("0", "9.9"))} for i in range(16)}
    fetch, calls = _db(docs, delay=0.25)
    t = time.monotonic()
    res = scan_dependencies("django==2.2.0\n", filename="requirements.txt", osv=OSVClient(fetch=fetch))
    assert len(res.findings) == 16 and len(calls) == 16
    assert time.monotonic() - t < 2.5                                # 16 x 0.25 s one after another was 4 s
