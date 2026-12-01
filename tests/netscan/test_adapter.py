"""Adapter maps NetFindings onto the platform Finding model.

Uses the real ``pentestiq.models`` when integrated into the tree; standalone it
installs a minimal stand-in so the engine kit tests without the platform.
"""
from dataclasses import dataclass, field

from pentestiq.netscan.model import HostResult, NetFinding, Service

try:
    import pentestiq.models as _REAL_MODELS  # noqa: F401
    _HAVE_REAL = True
except Exception:
    _HAVE_REAL = False


@dataclass
class _Sev:
    value: str


class _Enum:
    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, _Sev(v))


def _install_fake_models(monkeypatch):
    if _HAVE_REAL:
        return None                      # use the real models in the integrated tree
    import types
    mod = types.ModuleType("pentestiq.models")

    @dataclass
    class CVSS:
        base_score: float = None

    @dataclass
    class Evidence:
        type: str = ""
        ref: str = ""
        description: str = ""

    @dataclass
    class Finding:
        asset: object = None
        title: str = ""
        category: str = None
        severity: object = None
        confidence: object = None
        cvss: object = None
        source_tools: list = field(default_factory=list)
        evidence: list = field(default_factory=list)
        remediation: str = None
        references: list = field(default_factory=list)
        location: str = None
        attack: list = field(default_factory=list)

    mod.CVSS, mod.Evidence, mod.Finding = CVSS, Evidence, Finding
    mod.Severity = _Enum(INFO="info", LOW="low", MEDIUM="medium", HIGH="high", CRITICAL="critical")
    mod.Confidence = _Enum(LOW="low", MEDIUM="medium", HIGH="high")
    import sys
    monkeypatch.setitem(sys.modules, "pentestiq.models", mod)
    return mod


def _asset():
    if _HAVE_REAL:
        from pentestiq.models import Asset, AssetType
        return Asset(type=AssetType.INFRA, identifier="10.0.0.5")
    return object()


def test_to_findings_maps_fields(monkeypatch):
    _install_fake_models(monkeypatch)
    from pentestiq.netscan import adapter
    host = HostResult(host="h", ip="10.0.0.5", alive=True)
    host.services.append(Service(port=22, name="ssh", product="OpenSSH", version="7.6p1"))
    host.add(NetFinding(title="Unauthenticated Redis access", severity="critical",
                        category="unauth-access", port=6379, confidence="high",
                        evidence="INFO ok", remediation="set requirepass", references=["CWE-306"]))
    host.add(NetFinding(title="OpenSSH CVEs", severity="high", category="vulnerable-service",
                        port=22, cves=["CVE-2024-6387"], cvss=8.1, attack=["T1190"]))
    out = adapter.to_findings(host, asset=_asset())
    assert len(out) == 2
    crit = next(f for f in out if f.severity.value == "critical")
    assert crit.location == "6379/tcp" and "CWE-306" in crit.references
    ssh = next(f for f in out if "CVE-2024-6387" in f.references)
    assert ssh.cvss.base_score == 8.1 and ssh.attack == ["T1190"]


def test_service_summary():
    from pentestiq.netscan import adapter
    host = HostResult(host="h", ip="10.0.0.5", alive=True, os_guess="Linux")
    host.services.append(Service(port=443, name="https", product="nginx", version="1.18.0", tunnel="ssl"))
    s = adapter.service_summary(host)
    assert s["ip"] == "10.0.0.5" and s["services"][0]["tls"] is True and s["os_guess"] == "Linux"
