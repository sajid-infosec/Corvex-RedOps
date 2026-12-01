"""L-4: informational entries are not written up as confirmed weaknesses.

The crawler's coverage entry ("Crawler mapped N URL(s) ...") got the generic
narrative "The assessment confirmed a security weakness at this location", its
evidence was a raw dict, and the finding header showed an empty bold CWE slot
("****") for findings without a CWE.
"""
from __future__ import annotations

import io
import re
import zipfile

from pentestiq.models import Asset, AssetType, Engagement, Evidence, Finding, Severity
from pentestiq.models.enums import Confidence
from pentestiq.reporting import (build_narrative, compute_stats, render_docx, render_html,
                                 render_markdown)
from pentestiq.reporting.knowledge import describe, evidence_blocks, impact, readable_stats

A = Asset(type=AssetType.WEB, identifier="https://app.test")
STATS = {"pages_crawled": 12, "urls": 40, "forms": 3, "js_endpoints": 4, "assets": 9,
         "endpoint_templates": 5, "idor_candidates": 2}
WEAKNESS = "confirmed a security weakness"


def _crawler(description):
    return Finding(asset=A, title="Crawler mapped 40 URL(s), 3 form(s), 5 endpoint(s)",
                   category="A04:2021", severity=Severity.INFO, confidence=Confidence.HIGH,
                   source_tools=["corvex-crawler"],
                   evidence=[Evidence(type="discovery", ref="https://app.test", description=description)])


def test_crawler_entry_is_described_as_coverage_not_a_weakness():
    f = _crawler(readable_stats(STATS))
    text = describe(f)
    assert WEAKNESS not in text
    assert "covered" in text and "not a weakness" in text
    assert impact(f).startswith("None.")


def test_crawler_counters_are_readable_text():
    s = readable_stats(STATS)
    assert s.startswith("pages crawled: 12, URLs: 40, forms: 3")
    assert "{" not in s and "_" not in s
    assert readable_stats({"engine": "spa", "pages_rendered": 3}) == "pages rendered: 3"


def test_old_dict_evidence_is_rendered_as_text():
    f = _crawler(str(STATS))                       # how earlier versions saved it
    (label, body), = evidence_blocks(f)
    assert label == "Discovery"
    assert "pages crawled: 12" in body and "{'" not in body
    assert "{'" not in describe(f)


def test_other_informational_findings_get_a_neutral_narrative():
    f = Finding(asset=A, title="Internal hostnames in page", category="A01:2021",
                severity=Severity.INFO, source_tools=["corvex-checks"])
    assert WEAKNESS not in describe(f)
    assert "not a confirmed weakness" in describe(f)


def test_real_weaknesses_keep_the_weakness_narrative():
    f = Finding(asset=A, title="Something odd", category="A05:2021",
                severity=Severity.MEDIUM, source_tools=["corvex-checks"])
    assert WEAKNESS in describe(f)


def _engagement():
    return Engagement(name="t", assets=[A], findings=[
        _crawler(str(STATS)),
        Finding(asset=A, title="Something odd", category="A05:2021", severity=Severity.MEDIUM,
                source_tools=["corvex-checks"]),
    ])


def test_report_headers_have_no_empty_cwe_slot():
    eng = _engagement()
    st = compute_stats(eng)
    nar = build_narrative(eng, st, None)
    md = render_markdown(eng, st, nar)
    assert "****" not in md
    html = render_html(eng, st, nar)
    assert not re.search(r"·\s*·", html)
    detail = md.split("### F-002 — Crawler mapped", 1)[1].split("###", 1)[0]
    assert WEAKNESS not in detail and "pages crawled: 12" in detail
    doc = zipfile.ZipFile(io.BytesIO(render_docx(eng, st, nar))).read("word/document.xml").decode()
    assert not re.search(r"·\s*·", re.sub(r"<[^>]+>", "", doc))


def test_coverage_entry_ranks_last_and_is_not_a_key_finding():
    eng = _engagement()                       # crawler entry added first, no risk scores
    st = compute_stats(eng)
    md = render_markdown(eng, st, build_narrative(eng, st, None))
    assert "**F-001 — Something odd**" in md
    key_section = md.split("## 2.", 1)[0]
    assert "Crawler mapped" not in key_section
