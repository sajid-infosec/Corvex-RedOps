"""Deep Scan orchestrator.

Runs every passive analyzer over the captured flows and assembles one report:
attack surface, site map, parameter catalog, credential inventory, auth and
session reconstruction, and passive security findings. It sends no traffic.

``scope_hosts`` (host globs) limits the analysis to in-scope traffic — browsing
through the proxy captures third-party requests too (analytics, CDNs) that are
not the client's to be judged on.
"""
from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field

from ..findings import Aggregator, Finding, SEVERITY_ORDER
from . import auth, params, passive, secrets, sitemap

ENGINE_NAME = "Attack Surface Deep Scan"
ENGINE_VERSION = "2.0.0"


@dataclass
class DeepScanReport:
    engine: str = ENGINE_NAME
    engine_version: str = ENGINE_VERSION
    generated_at: float = field(default_factory=time.time)
    scope_hosts: list = field(default_factory=list)
    flow_count: int = 0
    flows_out_of_scope: int = 0
    attack_surface: dict = field(default_factory=dict)
    sitemap: dict = field(default_factory=dict)
    parameters: list = field(default_factory=list)
    reflected_parameters: list = field(default_factory=list)
    secrets: list = field(default_factory=list)
    auth: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    severity_counts: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "engine": self.engine, "engine_version": self.engine_version,
            "generated_at": self.generated_at, "scope_hosts": self.scope_hosts,
            "flow_count": self.flow_count, "flows_out_of_scope": self.flows_out_of_scope,
            "attack_surface": self.attack_surface, "sitemap": self.sitemap,
            "parameters": self.parameters, "reflected_parameters": self.reflected_parameters,
            "secrets": self.secrets, "auth": self.auth, "findings": self.findings,
            "severity_counts": self.severity_counts,
        }


def _in_scope(host: str, patterns) -> bool:
    if not patterns:
        return True
    h = (host or "").lower()
    return any(fnmatch.fnmatch(h, p.lower()) or h == p.lower() for p in patterns)


def _reflection_findings(reflected, agg: Aggregator) -> None:
    from urllib.parse import urlsplit
    for rec in reflected:
        for ep in sorted(rec.reflected_at):
            method, _, rest = ep.partition(" ")
            u = urlsplit(rest or ep)
            default = (u.scheme == "https" and u.port == 443) or (u.scheme == "http" and u.port == 80)
            netloc = u.hostname if default or not u.port else f"{u.hostname}:{u.port}"
            loc = f"{u.scheme}://{netloc}{sitemap.template(u.path)}"
            agg.add(Finding(id="reflected-parameter",
                            title=f"Parameter '{rec.name}' is reflected in the response",
                            severity="info", confidence="tentative", category="surface",
                            location=loc,
                            evidence=f"The submitted value of '{rec.name}' appears verbatim in the {method} response",
                            remediation="Lead only: test this input for XSS / injection with the Repeater or an active scan.",
                            cwe="CWE-79", owasp="A03:2021", extra={"param": rec.name}), ep)


def run(flows, scope_hosts=None) -> DeepScanReport:
    """Run a full Deep Scan over an iterable of Flow objects."""
    all_flows = list(flows)
    patterns = [p for p in (scope_hosts or []) if p]
    flows_in = [f for f in all_flows if _in_scope(f.request.host, patterns)]
    report = DeepScanReport(flow_count=len(flows_in),
                            flows_out_of_scope=len(all_flows) - len(flows_in))

    smap = sitemap.build(flows_in)
    report.sitemap = smap
    report.scope_hosts = patterns or sorted(smap.keys())
    report.attack_surface = {
        "hosts": len(smap),
        "endpoints": sum(h["count"] for h in smap.values()),
        "endpoint_templates": sum(h.get("templates", h["count"]) for h in smap.values()),
    }

    catalog = params.build_catalog(flows_in)
    report.parameters = [r.to_dict() for r in sorted(catalog.values(), key=lambda r: r.name)]
    reflected = params.reflected_params(catalog)
    report.reflected_parameters = [r.to_dict() for r in reflected]
    report.attack_surface["parameters"] = len(catalog)

    hits = secrets.scan_all(flows_in)
    report.secrets = [h.to_dict() for h in hits]
    report.attack_surface["credentials_seen"] = len(hits)

    report.auth = auth.analyze(flows_in).to_dict()

    findings = passive.check_all(flows_in)
    agg = Aggregator()
    _reflection_findings(reflected, agg)
    final = sorted(findings + agg.findings(), key=lambda f: (f.rank, f.id), reverse=True)
    report.findings = [f.to_dict() for f in final]

    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in final:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    report.severity_counts = counts
    return report
