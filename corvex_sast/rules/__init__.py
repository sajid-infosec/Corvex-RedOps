"""Language specs registry."""
from __future__ import annotations

import importlib

_LANG_MODULES = {
    "python": "corvex_sast.rules.specs.python",
    "java": "corvex_sast.rules.specs.java",
    "javascript": "corvex_sast.rules.specs.javascript",
    "typescript": "corvex_sast.rules.specs.javascript",
    "php": "corvex_sast.rules.specs.php",
    "go": "corvex_sast.rules.specs.go",
    "csharp": "corvex_sast.rules.specs.csharp",
}

_cache: dict = {}


def get_specs() -> dict:
    if _cache:
        return dict(_cache)
    for lang, modname in _LANG_MODULES.items():
        try:
            mod = importlib.import_module(modname)
        except ImportError:
            continue
        spec = mod.SPEC
        if lang == "typescript":
            spec = getattr(mod, "TS_SPEC", spec)
        _cache[lang] = spec
    return dict(_cache)


def rule_catalog() -> list:
    """Every (language, kind) pair the engine can report, for docs and SARIF rule lists."""
    from .catalog import KINDS
    out = []
    for lang, spec in get_specs().items():
        kinds = sorted({s.vuln for s in spec.sinks} | {c.vuln for c in spec.checks} | {s.vuln for s in spec.stores}
                       | set(spec.engine_kinds))
        if spec.route_return_xss:
            kinds = sorted(set(kinds) | {"xss"})
        for k in kinds:
            md = KINDS.get(k, {})
            out.append({"id": f"corvex.{lang}.{k}", "language": lang, "kind": k, "title": md.get("title", k),
                        "cwe": md.get("cwe"), "severity": md.get("severity"), "owasp2021": md.get("owasp21"),
                        "owasp2025": md.get("owasp25"), "remediation": md.get("fix", "")})
    return out
