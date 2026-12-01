"""SARIF 2.1.0 output (one run, rules for every kind reported, code flows for taint traces)."""
from __future__ import annotations

from .._version import ENGINE_NAME, __version__

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SEC = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def to_sarif(result, root_uri: str | None = None) -> dict:
    rules: dict = {}
    results = []
    for f in result.findings:
        if f.rule_id not in rules:
            tags = ["security"]
            if f.cwe:
                tags.append(f"CWE-{f.cwe}")
            if f.owasp2021:
                tags.append(f"OWASP-{f.owasp2021}")
            if f.owasp2025:
                tags.append(f"OWASP-{f.owasp2025}")
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.kind,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f"{f.title} ({f.language})"},
                "help": {"text": f.remediation, "markdown": f.remediation},
                "helpUri": f.references[0] if f.references else None,
                "defaultConfiguration": {"level": _LEVEL.get(f.severity, "warning")},
                "properties": {"tags": tags, "security-severity": _SEC.get(f.severity, "5.0"),
                               "precision": {"high": "high", "medium": "medium", "low": "low"}[f.confidence],
                               "cwe": f"CWE-{f.cwe}" if f.cwe else None,
                               "corvex/category": f"CWE-{f.cwe}" if f.cwe else None},
            }
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.file, **({"uriBaseId": "SRCROOT"} if root_uri else {})},
                                    "region": {"startLine": max(f.line, 1), "startColumn": f.col + 1,
                                               "endLine": max(f.end_line or f.line, f.line),
                                               "snippet": {"text": f.snippet}}}}
        r = {
            "ruleId": f.rule_id,
            "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [loc],
            "partialFingerprints": {"corvex/v1": f.fingerprint},
            "properties": {"severity": f.severity, "confidence": f.confidence, "cwe": f.cwe,
                           "owasp2021": f.owasp2021, "owasp2025": f.owasp2025, "engine": f.engine},
        }
        if f.trace and len(f.trace) > 1:
            r["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": s.file},
                                                   "region": {"startLine": max(s.line, 1)}},
                              "message": {"text": s.note}}} for s in f.trace]}]}]
        results.append(r)
    run = {
        "tool": {"driver": {"name": ENGINE_NAME, "semanticVersion": __version__, "version": __version__,
                            "informationUri": "https://corvex-redops.com",
                            "rules": [{k: v for k, v in r.items() if v is not None} for r in rules.values()]}},
        "results": results,
        "columnKind": "unicodeCodePoints",
    }
    if root_uri:
        run["originalUriBaseIds"] = {"SRCROOT": {"uri": root_uri}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}
