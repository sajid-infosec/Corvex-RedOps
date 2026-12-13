"""Scan orchestration: discover -> parse -> index -> interpret -> finalize."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from . import __version__
from .analysis.engine import Interp
from .analysis.project import Project
from .discovery import DiscoveryConfig, discover, read_text
from .frontends import parse_file
from .model import FileStat, Finding, ScanResult, TraceStep
from .rules import get_specs
from .rules.catalog import SEVERITY_ORDER, meta
from . import suppress as _sup


@dataclass
class ScanConfig:
    include_tests: bool = False
    languages: tuple = ()                 # restrict to these languages (empty = all)
    exclude: tuple = ()                   # extra glob excludes (relative paths)
    max_file_bytes: int = 1_500_000
    max_files: int = 50_000
    min_severity: str = "info"
    min_confidence: str = "low"
    sources: tuple = ("remote", "weakrand")   # add "local" to treat CLI args / env as attacker data
    baseline: str | None = None           # path to a baseline JSON (fingerprints to suppress)
    inline_suppressions: bool = True
    max_call_depth: int = 6
    time_budget_s: float = 20.0           # per function
    parser: str = "auto"                  # auto | ast | tree-sitter | lexical
    external: tuple = ()                  # optional external layers, e.g. ("semgrep",)
    external_config: str | None = None
    extra: dict = field(default_factory=dict)


_CONF = {"low": 0, "medium": 1, "high": 2}


def scan(path: str, config: ScanConfig | None = None) -> ScanResult:
    cfg = config or ScanConfig()
    t0 = time.monotonic()
    root = os.path.abspath(path)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    res = ScanResult(root=root, engine_version=__version__)
    dcfg = DiscoveryConfig(max_file_bytes=cfg.max_file_bytes, max_files=cfg.max_files,
                           include_tests=cfg.include_tests, exclude_globs=tuple(cfg.exclude),
                           languages=frozenset(cfg.languages))
    files, configs, skipped = discover(root, dcfg)
    for rel, why in skipped:
        res.files.append(FileStat(rel, "", "skipped", 0, why))
    specs = get_specs()
    modules = []
    for sf in files:
        src = read_text(sf.abspath)
        if src is None:
            res.files.append(FileStat(sf.relpath, sf.language, "skipped", 0, "binary or unreadable"))
            continue
        mod, mode, err = parse_file(src, sf.relpath, sf.language, cfg.parser)
        res.files.append(FileStat(sf.relpath, sf.language, mode, src.count("\n") + 1, err))
        if mod is not None:
            modules.append(mod)
    project = Project(modules, base)
    project.load_properties(base, configs)
    if os.path.isdir(root):
        from .analysis.openapi import find_operations
        project.api_operations = find_operations(root, dcfg.exclude_dirs)
    active = {k: v for k, v in specs.items() if any(m.lang == k for m in modules)}
    res.rules_run = sum(s.rule_count for s in active.values())
    interp = Interp(project, active, max_depth=cfg.max_call_depth, time_budget_s=cfg.time_budget_s,
                    sources=cfg.sources)
    interp.run()
    res.errors.extend(interp.errors)
    # lexical-mode modules carry pre-computed findings
    raw = _drop_shadowed_weak_secrets(list(interp.findings.values()))
    for m in modules:
        raw.extend(getattr(m, "lexical_findings", []) or [])
    by_path = {m.path: m for m in modules}
    findings = [_finalize(r, by_path) for r in raw]
    findings = [f for f in findings if _keep(f, cfg)]
    findings = _dedupe(findings)
    # optional external layers
    for layer in cfg.external:
        from .external import run_layer
        extra, info = run_layer(layer, root, cfg)
        res.layers[layer] = info
        findings = _merge_external(findings, extra)
    kept, suppressed = _sup.apply(findings, by_path, cfg, base)
    kept.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))
    res.findings = kept
    res.suppressed = suppressed
    res.duration_s = time.monotonic() - t0
    return res


def _finalize(r, by_path) -> Finding:
    md = meta(r.kind)
    mod = by_path.get(r.file)
    snippet = ""
    if mod is not None and 0 < r.line <= len(mod.lines):
        snippet = mod.lines[r.line - 1].strip()[:300]
    trace = []
    seen = set()
    for s in r.trace:
        key = (s.file, s.line, s.note)
        if key in seen or not s.file:
            continue
        seen.add(key)
        trace.append(TraceStep(s.file, s.line, s.note))
    f = Finding(rule_id=f"corvex.{r.lang}.{r.kind}", kind=r.kind, title=md["title"], message=r.message,
                severity=r.severity, confidence=r.confidence, file=r.file, line=r.line, col=r.col,
                end_line=r.end_line, language=r.lang, cwe=md.get("cwe"), owasp2021=md.get("owasp21"),
                owasp2025=md.get("owasp25"), snippet=snippet, remediation=md.get("fix", ""), trace=trace,
                source=r.source, sink=r.sink,
                references=[f"https://cwe.mitre.org/data/definitions/{md['cwe']}.html"] if md.get("cwe") else [])
    f.compute_fingerprint()
    return f


def _keep(f: Finding, cfg: ScanConfig) -> bool:
    if SEVERITY_ORDER.get(f.severity, 0) < SEVERITY_ORDER.get(cfg.min_severity, 0):
        return False
    if _CONF.get(f.confidence, 0) < _CONF.get(cfg.min_confidence, 0):
        return False
    return True


def _dedupe(findings):
    out = {}
    for f in findings:
        k = (f.kind, f.file, f.line)
        cur = out.get(k)
        if cur is None or _CONF.get(f.confidence, 0) > _CONF.get(cur.confidence, 0):
            out[k] = f
    return list(out.values())


def _merge_external(findings, extra):
    have = {(f.file, f.line, f.cwe) for f in findings}
    out = list(findings)
    for e in extra:
        if (e.file, e.line, e.cwe) in have:
            continue
        out.append(e)
    return out


def _drop_shadowed_weak_secrets(raw):
    """A weak-random token reported by name (``token = Math.random()``) is dropped when the same
    random value is already reported where it is used (a cookie, a header)."""
    def origin(r):
        return (r.trace[0].file, r.trace[0].line) if r.trace else None

    heur = lambda r: r.kind == "weakrand" and (r.sink or "").startswith("security-sensitive")  # noqa: E731
    used = {origin(r) for r in raw if r.kind == "weakrand" and not heur(r)}
    first = {}
    for r in raw:                       # one name-based report per random value (otp = ...; saved = otp)
        if heur(r) and origin(r) not in used:
            k = origin(r)
            if k not in first or (r.file, r.line) < (first[k].file, first[k].line):
                first[k] = r
    keep = {id(r) for r in first.values()}
    return [r for r in raw if not heur(r) or id(r) in keep]
