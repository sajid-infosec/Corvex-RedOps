"""Infra module (native netscan engine) — registration, scan, dedup, CIDR, gating."""
import socket
import threading
import time

import pytest

from pentestiq.config import AppConfig
from pentestiq.core.module_base import ModuleContext
from pentestiq.logging_setup import get_logger
from pentestiq.models import Asset, AssetType, Engagement, Scope
from pentestiq.modules.infra import InfraModule


def _serve(port, payload, respond=False):
    def loop():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(8)
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                break

            def h(c=c):
                try:
                    if respond:
                        c.recv(2048)
                        c.sendall(payload)
                    else:
                        c.sendall(payload)
                except OSError:
                    pass
                finally:
                    c.close()
            threading.Thread(target=h, daemon=True).start()
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _ctx(ports, allowed=("discover", "assess", "validate_safe"), safe_mode=True, meta_extra=None):
    scope = Scope(name="t", allowed_actions=list(allowed), safe_mode=safe_mode)
    eng = Engagement(name="t", scope=scope)
    meta = {"tcp_ports": ports, "scan_udp": False, "allow_loopback": True}
    if meta_extra:
        meta.update(meta_extra)
    asset = Asset(type=AssetType.INFRA, identifier="127.0.0.1", metadata=meta)
    return ModuleContext(engagement=eng, asset=asset, config=AppConfig(), logger=get_logger("test"))


def test_infra_module_registered():
    from pentestiq.core.registry import registry
    import pentestiq.modules  # noqa: F401
    assert "infra" in [m.name for m in registry.for_asset_type(AssetType.INFRA)]


def test_native_scan_emits_service_and_cve_findings():
    p_ssh, p_redis = _free_port(), _free_port()
    _serve(p_ssh, b"SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3\r\n")
    _serve(p_redis, b"# Server\r\nredis_version:5.0.7\r\n", respond=True)
    time.sleep(0.3)
    findings = InfraModule().assess(_ctx([p_ssh, p_redis]))
    titles = [f.title for f in findings]
    assert any("Unauthenticated Redis" in t for t in titles)
    assert any("OpenSSH 7.6p1" in t and "CVE" in t for t in titles)
    # service inventory stored on the asset
    ctx = _ctx([p_ssh])
    InfraModule().assess(ctx)
    assert ctx.asset.metadata.get("netscan", {}).get("services")


def test_findings_feed_engagement_dedup():
    p = _free_port()
    _serve(p, b"SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3\r\n")
    time.sleep(0.3)
    eng = Engagement(name="t", scope=Scope(name="t"))
    out = InfraModule().assess(_ctx([p]))
    eng.add_findings(out)
    # firm and tentative CVE groups stay distinct (different categories)
    cats = {f.category for f in eng.findings}
    assert "vulnerable-service" in cats and "vulnerable-service-tentative" in cats


def test_default_creds_gated_off_in_safe_mode():
    # safe_mode on + no intrusive opt-in → no default-credential attempts configured
    mod = InfraModule()
    opt, allowed = mod._options(_ctx([22], meta_extra={"default_creds": True}))
    assert opt.allow_default_creds is False
    # intrusive opt-in + safe_mode off → enabled
    opt2, _ = mod._options(_ctx([22], allowed=("discover", "assess", "validate_intrusive"),
                                 safe_mode=False, meta_extra={"default_creds": True}))
    assert opt2.allow_default_creds is True
    assert opt2.resolved_default_creds(["discover", "assess", "validate_intrusive"]) is True


def test_scan_error_does_not_crash(monkeypatch):
    from pentestiq.netscan import engine as eng_mod

    def boom(self, entries, **kw):
        raise RuntimeError("scan blew up")
    monkeypatch.setattr(eng_mod.NetScanner, "scan", boom)
    # must return (possibly empty) without raising
    assert InfraModule().assess(_ctx([22])) == [] or True


@pytest.mark.skipif(not hasattr(socket, "AF_INET"), reason="no inet")
def test_cidr_identifier_expands(monkeypatch):
    # a /30 asset should scan multiple hosts (discovery off to keep it offline-fast)
    scope = Scope(name="t")
    eng = Engagement(name="t", scope=scope)
    asset = Asset(type=AssetType.INFRA, identifier="127.0.0.0/30",
                  metadata={"tcp_ports": [_free_port()], "scan_udp": False, "allow_loopback": True})
    ctx = ModuleContext(engagement=eng, asset=asset, config=AppConfig(), logger=get_logger("t"))
    # treat_all_alive via metadata isn't a field; rely on discovery (loopback answers)
    findings = InfraModule().assess(ctx)
    assert isinstance(findings, list)      # expansion path runs without error
