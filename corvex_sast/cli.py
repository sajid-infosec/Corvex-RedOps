"""Command line: ``corvex-sast scan PATH`` / ``corvex-sast rules`` / ``corvex-sast baseline``."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, scan
from .archive import materialize
from .frontends import treesitter_available
from .scanner import ScanConfig

EXIT_FINDINGS = 1
EXIT_ERROR = 2
_SEV = ["info", "low", "medium", "high", "critical"]


def _config(a) -> ScanConfig:
    return ScanConfig(include_tests=a.include_tests, languages=tuple(a.lang or ()), exclude=tuple(a.exclude or ()),
                      min_severity=a.min_severity, min_confidence=a.min_confidence,
                      sources=("remote", "weakrand", "local") if a.local_sources else ("remote", "weakrand"),
                      baseline=a.baseline, inline_suppressions=not a.no_inline_suppressions,
                      parser=a.parser, external=tuple(a.external or ()), external_config=a.external_config)


def cmd_scan(a) -> int:
    try:
        path, cleanup = materialize(a.path)
    except Exception as e:
        print(f"error: cannot read {a.path}: {e}", file=sys.stderr)
        return EXIT_ERROR
    try:
        res = scan(path, _config(a))
    finally:
        cleanup()
    fmt = a.format
    if fmt == "sarif":
        from .output.sarif import to_sarif
        text = json.dumps(to_sarif(res), indent=1)
    elif fmt == "json":
        text = json.dumps(res.to_dict(), indent=1, default=str)
    elif fmt == "markdown":
        from .output.text import to_markdown
        text = to_markdown(res)
    else:
        from .output.text import to_text
        text = to_text(res, show_trace=not a.no_trace)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {a.output}: {len(res.findings)} findings", file=sys.stderr)
    else:
        print(text)
    if a.fail_on:
        lim = _SEV.index(a.fail_on)
        if any(_SEV.index(f.severity) >= lim for f in res.findings):
            return EXIT_FINDINGS
    return 0


def cmd_baseline(a) -> int:
    from .suppress import write_baseline
    path, cleanup = materialize(a.path)
    try:
        res = scan(path, _config(a))
    finally:
        cleanup()
    n = write_baseline(res.findings, a.out)
    print(f"baseline written: {a.out} ({n} fingerprints)")
    return 0


def cmd_rules(a) -> int:
    from .rules import rule_catalog
    rows = rule_catalog()
    if a.format == "json":
        print(json.dumps(rows, indent=1))
    else:
        for r in rows:
            print(f"{r['id']:40} CWE-{r['cwe']!s:5} {r['severity']:8} {r['title']}")
    return 0


def cmd_doctor(a) -> int:
    print(f"corvex-sast {__version__} on Python {sys.version.split()[0]}")
    for lang in ("python", "java", "javascript", "typescript", "php", "go", "csharp"):
        ts = treesitter_available(lang)
        mode = "ast + tree-sitter fallback" if lang == "python" and ts else ("ast" if lang == "python" else
                                                                            ("tree-sitter" if ts else "LEXICAL (install the grammar)"))
        print(f"  {lang:11} {mode}")
    from .external import find_binary
    print(f"  external pattern engine: {find_binary() or 'not installed (optional)'}")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog="corvex-sast", description="Corvex-RedOps native SAST engine")
    ap.add_argument("--version", action="version", version=f"corvex-sast {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("path", help="directory, file or archive (.zip / .tar.gz)")
        p.add_argument("--lang", action="append", help="only these languages (repeatable)")
        p.add_argument("--exclude", action="append", help="glob of relative paths to skip (repeatable)")
        p.add_argument("--include-tests", action="store_true", help="also scan test folders / files")
        p.add_argument("--min-severity", default="info", choices=_SEV)
        p.add_argument("--min-confidence", default="low", choices=["low", "medium", "high"])
        p.add_argument("--local-sources", action="store_true", help="treat CLI args / env vars as attacker data")
        p.add_argument("--baseline", help="baseline JSON: report only findings not in it")
        p.add_argument("--no-inline-suppressions", action="store_true")
        p.add_argument("--parser", default="auto", choices=["auto", "ast", "tree-sitter", "lexical"])
        p.add_argument("--external", action="append", help="optional external layer: pattern")
        p.add_argument("--external-config", help="rule config for the external layer")

    s = sub.add_parser("scan", help="scan source code")
    common(s)
    s.add_argument("-f", "--format", default="text", choices=["text", "json", "sarif", "markdown"])
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", choices=_SEV, help="exit 1 when a finding of this severity or higher exists")
    s.add_argument("--no-trace", action="store_true")
    s.set_defaults(fn=cmd_scan)

    b = sub.add_parser("baseline", help="write a baseline of the current findings")
    common(b)
    b.add_argument("-o", "--out", default=".corvex-sast-baseline.json")
    b.set_defaults(fn=cmd_baseline)

    r = sub.add_parser("rules", help="list the rule catalog")
    r.add_argument("-f", "--format", default="text", choices=["text", "json"])
    r.set_defaults(fn=cmd_rules)

    d = sub.add_parser("doctor", help="show which parsers are available")
    d.set_defaults(fn=cmd_doctor)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
