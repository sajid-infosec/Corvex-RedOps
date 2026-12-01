"""Human-readable text and Markdown reports."""
from __future__ import annotations

from .._version import ENGINE_NAME, __version__

_ORDER = ["critical", "high", "medium", "low", "info"]


def to_text(result, show_trace: bool = True) -> str:
    out = [f"{ENGINE_NAME} {__version__} — {result.root}",
           f"{result.files_scanned} files, {len(result.findings)} findings "
           f"({', '.join(f'{k}: {v}' for k, v in sorted(result.by_severity().items(), key=lambda kv: _ORDER.index(kv[0]) if kv[0] in _ORDER else 9))}), "
           f"{len(result.suppressed)} suppressed, {result.duration_s:.1f}s", ""]
    for f in result.findings:
        out.append(f"[{f.severity.upper():8}] {f.title}  ({f.rule_id}, CWE-{f.cwe}, confidence {f.confidence})")
        out.append(f"  {f.file}:{f.line}  {f.snippet}")
        out.append(f"  {f.message}")
        if show_trace and len(f.trace) > 1:
            for s in f.trace:
                out.append(f"    -> {s.file}:{s.line}  {s.note}")
        out.append("")
    return "\n".join(out)


def to_markdown(result) -> str:
    sev = result.by_severity()
    lines = [f"# Source-code security scan", "",
             f"*{ENGINE_NAME} {__version__}* — `{result.root}`", "",
             f"| Files | Findings | Critical | High | Medium | Low | Suppressed |",
             "|---|---|---|---|---|---|---|",
             f"| {result.files_scanned} | {len(result.findings)} | {sev.get('critical', 0)} | {sev.get('high', 0)} | "
             f"{sev.get('medium', 0)} | {sev.get('low', 0)} | {len(result.suppressed)} |", ""]
    for f in result.findings:
        lines.append(f"## {f.severity.capitalize()}: {f.title} — `{f.file}:{f.line}`")
        lines.append("")
        lines.append(f"- Rule: `{f.rule_id}` · CWE-{f.cwe} · OWASP {f.owasp2021} / {f.owasp2025} · confidence {f.confidence}")
        lines.append(f"- {f.message}")
        if f.snippet:
            lines.append(f"\n```\n{f.snippet}\n```")
        if len(f.trace) > 1:
            lines.append("\nData flow:\n")
            for s in f.trace:
                lines.append(f"1. `{s.file}:{s.line}` {s.note}")
        if f.remediation:
            lines.append(f"\n**Fix:** {f.remediation}")
        lines.append("")
    return "\n".join(lines)
