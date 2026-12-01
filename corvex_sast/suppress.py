"""Suppressions: inline comments and a baseline file of fingerprints.

Inline (same line or the line above the finding)::

    os.system(cmd)            # corvex-ignore            (any rule)
    os.system(cmd)            # corvex-ignore: cmdi      (one kind, or a full rule id)
    eval(x)  // nosec                                    (common convention, any rule)
    // corvex-ignore-next-line: sqli

Baseline: ``corvex-sast baseline`` writes the current findings' fingerprints to a JSON
file; later scans with ``--baseline`` report only new findings. Fingerprints ignore line
numbers, so moving code does not resurrect a baselined finding.
"""
from __future__ import annotations

import json
import os
import re

_INLINE = re.compile(r"(?:#|//|/\*|--)\s*(?:corvex-ignore(?:-next-line)?|nosec|nosemgrep|NOSONAR)"
                     r"(?:\s*[:=]\s*([\w.,\- ]+))?", re.I)


def _matches(spec: str | None, f) -> bool:
    if not spec:
        return True
    for tok in re.split(r"[,\s]+", spec.strip()):
        if not tok:
            continue
        t = tok.lower()
        if t in (f.kind.lower(), f.rule_id.lower()) or (f.cwe and t in (f"cwe-{f.cwe}", str(f.cwe))):
            return True
    return False


def inline_reason(f, mod) -> bool:
    if mod is None or not mod.lines:
        return False
    for ln in (f.line, f.line - 1):
        if 0 < ln <= len(mod.lines):
            text = mod.lines[ln - 1]
            m = _INLINE.search(text)
            if not m:
                continue
            if ln == f.line - 1 and "next-line" not in text.lower() and text.strip()[:2] not in ("#", "//", "/*"):
                continue
            if _matches(m.group(1), f):
                return True
    return False


def load_baseline(path: str) -> set:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return set()
    if isinstance(data, dict):
        data = data.get("fingerprints") or [x.get("fingerprint") for x in data.get("findings", [])]
    return {x for x in (data or []) if isinstance(x, str)}


def write_baseline(findings, path: str) -> int:
    fps = sorted({f.fingerprint for f in findings if f.fingerprint})
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "fingerprints": fps}, fh, indent=1)
    os.replace(tmp, path)
    return len(fps)


def apply(findings, by_path, cfg, base):
    baseline = load_baseline(cfg.baseline) if cfg.baseline else set()
    kept, sup = [], []
    for f in findings:
        if cfg.inline_suppressions and inline_reason(f, by_path.get(f.file)):
            f.suppressed = "inline"
            sup.append(f)
        elif f.fingerprint in baseline:
            f.suppressed = "baseline"
            sup.append(f)
        else:
            kept.append(f)
    return kept, sup
