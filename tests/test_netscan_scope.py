"""Scope inside a CIDR or range (kept outside tests/netscan/, which the netscan kit's integrator
rewrites): an excluded address is never scanned when the scope blocks, and is scanned but logged
and audited in warn mode, the same rule the workflow applies to a whole asset."""
from pentestiq.config import AppConfig
from pentestiq.core.module_base import ModuleContext
from pentestiq.logging_setup import get_logger
from pentestiq.models import Asset, AssetType, Engagement, Enforcement, Scope
from pentestiq.modules import infra as infra_mod
from pentestiq.netscan.model import ScanResult


class _Audit:
    def __init__(self):
        self.rows = []

    def log(self, event, **kw):
        self.rows.append((event, kw))


def _run(monkeypatch, enforcement, exclusions=("127.0.0.2",), in_scope=()):
    seen = []
    monkeypatch.setattr(infra_mod.NetScanner, "scan", lambda self, entries, **kw: seen.extend(entries) or ScanResult())
    monkeypatch.setattr(infra_mod.InfraModule, "__init__", lambda self: setattr(self, "extra_tools", []))
    scope = Scope(name="t", in_scope=list(in_scope), exclusions=list(exclusions), enforcement=enforcement)
    asset = Asset(type=AssetType.INFRA, identifier="127.0.0.0/30", metadata={"allow_loopback": True, "scan_udp": False})
    audit = _Audit()
    ctx = ModuleContext(engagement=Engagement(name="t", scope=scope, assets=[asset]), asset=asset,
                        config=AppConfig(), logger=get_logger("t"), audit=audit)
    infra_mod.InfraModule().assess(ctx)
    return seen, audit.rows


def test_block_skips_excluded_address(monkeypatch):
    seen, rows = _run(monkeypatch, Enforcement.BLOCK)
    assert "127.0.0.2" not in seen and "127.0.0.1" in seen
    assert any(kw.get("target") == "127.0.0.2" and kw.get("result") == "blocked" for _, kw in rows)


def test_block_respects_in_scope_list(monkeypatch):
    seen, _ = _run(monkeypatch, Enforcement.BLOCK, exclusions=(), in_scope=("127.0.0.1",))
    assert seen == ["127.0.0.1"]


def test_warn_scans_but_audits(monkeypatch):
    seen, rows = _run(monkeypatch, Enforcement.WARN)
    assert "127.0.0.2" in seen
    assert any(kw.get("target") == "127.0.0.2" and kw.get("result") == "allowed (warn)" for _, kw in rows)


def test_single_host_left_to_the_workflow(monkeypatch):
    seen = []
    monkeypatch.setattr(infra_mod.NetScanner, "scan", lambda self, entries, **kw: seen.extend(entries) or ScanResult())
    monkeypatch.setattr(infra_mod.InfraModule, "__init__", lambda self: setattr(self, "extra_tools", []))
    asset = Asset(type=AssetType.INFRA, identifier="127.0.0.1", metadata={"allow_loopback": True})
    ctx = ModuleContext(engagement=Engagement(name="t", scope=Scope(name="t"), assets=[asset]), asset=asset,
                        config=AppConfig(), logger=get_logger("t"))
    infra_mod.InfraModule().assess(ctx)
    assert seen == ["127.0.0.1"]
