"""H-4: when a backend can't run, times out or fails, the scan says so on the
engagement (run_notes) instead of reporting a clean "completed". Notes use the
neutral engine name, never the third-party tool's name or raw error text."""
from __future__ import annotations

import logging
import subprocess
import threading

import pytest

from pentestiq.config import AppConfig
from pentestiq.core.module_base import ModuleContext, PentestModule
from pentestiq.core.registry import ModuleRegistry
from pentestiq.core.workflow import WorkflowRunner
from pentestiq.integrations.base import ToolIntegration
from pentestiq.integrations.nuclei_tool import NucleiIntegration
from pentestiq.models import Asset, AssetType, Engagement, Scope

LOG = logging.getLogger("t")
ASSET = Asset(type=AssetType.WEB, identifier="https://app.test")


def _ctx(eng=None):
    eng = eng or Engagement(name="t")
    return eng, ModuleContext(engagement=eng, asset=ASSET, config=AppConfig(), logger=LOG)


class _Tool(ToolIntegration):
    tool_name = "Nuclei"          # a third-party name: must never reach a note
    binary = "definitely-not-installed-xyz"
    engine_key = "nuclei"

    def __init__(self, behaviour="ok", **kw):
        self.behaviour = behaviour
        for k, v in kw.items():
            setattr(self, k, v)

    def run(self, asset, ctx=None):
        if self.behaviour == "timeout":
            raise subprocess.TimeoutExpired("nuclei", 5)
        if self.behaviour == "fail":
            raise RuntimeError("nuclei failed (2): template error /root/secret")
        return "not json"

    def parse(self, raw, asset):
        if self.behaviour == "badparse":
            raise ValueError("bad nuclei output")
        return []


def test_engagement_note_is_one_line_and_deduplicated():
    eng = Engagement(name="t")
    threads = [threading.Thread(target=eng.note, args=("Same\n  note",)) for _ in range(20)]
    [t.start() for t in threads]; [t.join() for t in threads]
    eng.note("")
    assert eng.run_notes == ["Same note"]


def test_missing_backend_is_noted_only_when_it_is_a_real_gap():
    eng, ctx = _ctx()
    assert _Tool(report_if_missing=False).scan(ASSET, ctx) == [] and eng.run_notes == []
    _Tool(report_if_missing=True).scan(ASSET, ctx)
    assert eng.run_notes == ["Template-based scanning engine: no checks ran, because it isn't "
                             "installed on this server."]


@pytest.mark.parametrize("behaviour, words", [("timeout", "timed out"), ("fail", "failed"),
                                              ("badparse", "could not be read")])
def test_backend_failures_are_noted_with_the_neutral_name(behaviour, words, monkeypatch):
    monkeypatch.setattr(_Tool, "is_available", lambda self: True)
    eng, ctx = _ctx()
    assert _Tool(behaviour).scan(ASSET, ctx) == []
    (note,) = eng.run_notes
    assert words in note and "https://app.test" in note
    assert "Template-based scanning engine" in note
    assert "nuclei" not in note.lower() and "/root/secret" not in note


def test_template_engine_without_templates_is_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(NucleiIntegration, "is_available", lambda self: True)
    empty = tmp_path / "templates"
    empty.mkdir()
    monkeypatch.setenv("NUCLEI_TEMPLATES", str(empty))
    eng, ctx = _ctx()
    assert NucleiIntegration().scan(ASSET, ctx) == []
    assert any("no template set is installed" in n for n in eng.run_notes)
    (empty / "t.yaml").write_text("id: t\n", encoding="utf-8")
    assert NucleiIntegration().unavailable_reason() is None


class _Broken(PentestModule):
    asset_type = AssetType.INFRA
    name = "fake"

    def discover(self, ctx):
        raise RuntimeError("discover boom")

    def assess(self, ctx):
        raise RuntimeError("assess boom")


def test_module_phase_failures_are_noted(tmp_path):
    reg = ModuleRegistry()
    reg.register(_Broken)
    eng = Engagement(name="t", scope=Scope(in_scope=["10.9.9.9"]),
                     assets=[Asset(type=AssetType.INFRA, identifier="10.9.9.9")])
    out = WorkflowRunner(AppConfig(data_dir=str(tmp_path)), LOG, reg).run(eng)
    assert any(n.startswith("Discovery (fake) on") for n in out.run_notes)
    assert any(n.startswith("The fake checks on") and "findings are missing" in n
               for n in out.run_notes)


def test_web_crawl_gaps_are_noted(monkeypatch):
    from pentestiq.crawler import CrawlResult, Crawler, SpaCrawler
    from pentestiq.modules.web import WebModule
    asset = Asset(type=AssetType.WEB, identifier="https://app.test", metadata={"spa_crawl": True})
    monkeypatch.setattr(Crawler, "crawl", lambda self, target, headers=None: CrawlResult(seed=target))
    monkeypatch.setattr(SpaCrawler, "is_available", staticmethod(lambda: False))
    eng = Engagement(name="t")
    WebModule().discover(ModuleContext(engagement=eng, asset=asset, config=AppConfig(), logger=LOG))
    assert any("browser-rendered crawl didn't run" in n for n in eng.run_notes)

    def boom(self, target, headers=None):
        raise ConnectionError("refused")
    monkeypatch.setattr(Crawler, "crawl", boom)
    eng = Engagement(name="t")
    WebModule().discover(ModuleContext(engagement=eng, asset=asset, config=AppConfig(), logger=LOG))
    assert any("crawl of https://app.test failed" in n for n in eng.run_notes)
