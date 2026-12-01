"""Corvex-RedOps native SAST engine.

    from corvex_sast import scan
    result = scan("/path/to/source")          # dir, single file
    for f in result.findings:
        print(f.severity, f.rule_id, f.location(), f.message)

Native-first: Python is parsed with the standard library; Java, JavaScript/TypeScript,
PHP, Go and C# with tree-sitter grammar wheels (no external binary). An optional external
engine can be layered on top (see ``corvex_sast.external``).
"""
from ._version import __version__, ENGINE_NAME, ENGINE_CODE
from .model import Finding, ScanResult, TraceStep
from .scanner import ScanConfig, scan

__all__ = ["scan", "ScanConfig", "ScanResult", "Finding", "TraceStep", "__version__", "ENGINE_NAME",
           "ENGINE_CODE"]
