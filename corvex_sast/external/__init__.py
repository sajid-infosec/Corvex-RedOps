"""Optional external layer: a pattern engine CLI (opengrep / semgrep) run with *your* rules.

Off by default. Enable with ``ScanConfig(external=("pattern",), external_config="rules/")`` or the
CLI flags ``--external pattern --external-config rules/``. The native engine never depends on it.

Licensing note: the native engine ships no third-party rules. Point ``external_config`` at a
rule set you are licensed to use (your own rules, or an openly licensed set); some public rule
registries restrict use inside commercial or hosted products.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

from ..model import Finding, TraceStep
from ..rules.catalog import KINDS

BINARIES = ("opengrep", "semgrep")

_CWE_KIND = {v["cwe"]: k for k, v in KINDS.items() if v.get("cwe")}
_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def find_binary():
    custom = os.environ.get("CORVEX_SAST_EXTERNAL_BIN")
    if custom and shutil.which(custom):
        return shutil.which(custom)
    for b in BINARIES:
        p = shutil.which(b)
        if p:
            return p
    return None


def run_layer(name, root, cfg):
    if name not in ("pattern", "opengrep", "semgrep"):
        return [], {"available": False, "error": f"unknown layer {name}"}
    binary = find_binary()
    conf = cfg.external_config or os.environ.get("CORVEX_SAST_EXTERNAL_CONFIG") or \
        os.environ.get("CORVEX_SEMGREP_CONFIG")
    if not binary:
        return [], {"available": False, "error": "no external pattern-engine binary on PATH"}
    if not conf:
        return [], {"available": True, "error": "no rule configuration given (external_config)"}
    if not os.path.exists(conf):
        # only the user's own local rules: registry configs ("auto", "p/...", URLs) carry licence
        # terms that restrict commercial and SaaS use, so they are never fetched from here
        return [], {"available": True, "error": "external_config must be a local rule file or folder"}
    cmd = [binary, "scan", "--sarif", "--quiet", "--metrics=off", "--disable-version-check", "--config", conf,
           "--timeout", "30", root]
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=env, encoding="utf-8",
                              errors="replace")
        sarif = json.loads(proc.stdout or "{}")
    except Exception as e:      # the layer is optional: report and carry on
        return [], {"available": True, "error": f"{type(e).__name__}: {e}"[:300]}
    out = from_sarif(sarif, root)
    return out, {"available": True, "findings": len(out), "binary": os.path.basename(binary)}


def from_sarif(sarif: dict, root: str) -> list:
    import re
    out = []
    root = os.path.abspath(root)
    for run in sarif.get("runs") or []:
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or "external"
            rule = rules.get(rid) or {}
            tags = " ".join(map(str, ((rule.get("properties") or {}).get("tags") or [])))
            m = re.search(r"CWE-(\d+)", tags + " " + json.dumps(rule.get("properties") or {}))
            cwe = int(m.group(1)) if m else None
            kind = _CWE_KIND.get(cwe, "external")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "")
            if uri.startswith("file://"):
                uri = uri[7:]
            if os.path.isabs(uri):
                try:
                    uri = os.path.relpath(uri, root)
                except ValueError:
                    pass
            reg = loc.get("region") or {}
            line = int(reg.get("startLine") or 0)
            md = KINDS.get(kind, {})
            f = Finding(rule_id=f"external.{rid}", kind=kind, title=md.get("title") or rid,
                        message=(res.get("message") or {}).get("text", rid), severity=_SEV.get(res.get("level"), "medium"),
                        confidence="medium", file=uri.replace("\\", "/"), line=line, col=int(reg.get("startColumn") or 1) - 1,
                        end_line=int(reg.get("endLine") or line), language="", cwe=cwe, owasp2021=md.get("owasp21"),
                        owasp2025=md.get("owasp25"), snippet=((reg.get("snippet") or {}).get("text") or "").strip()[:300],
                        remediation=md.get("fix", ""), trace=[TraceStep(uri, line, "external pattern match")],
                        engine="external")
            f.compute_fingerprint()
            out.append(f)
    return out
