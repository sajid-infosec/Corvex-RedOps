"""Result objects: one :class:`Finding` per vulnerable location, one :class:`ScanResult` per scan."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class TraceStep:
    file: str
    line: int
    note: str


@dataclass
class Finding:
    rule_id: str                 # corvex.<lang>.<kind>
    kind: str
    title: str
    message: str
    severity: str                # critical | high | medium | low | info
    confidence: str              # high | medium | low
    file: str                    # relative to scan root, forward slashes
    line: int
    col: int = 0
    end_line: int = 0
    language: str = ""
    cwe: Optional[int] = None
    owasp2021: Optional[str] = None
    owasp2025: Optional[str] = None
    snippet: str = ""
    remediation: str = ""
    trace: list = field(default_factory=list)     # [TraceStep]
    source: Optional[str] = None                  # description of the taint source
    sink: Optional[str] = None                    # description of the sink
    engine: str = "corvex-sast"                   # or the optional external layer
    fingerprint: str = ""
    suppressed: Optional[str] = None              # None | inline | baseline
    references: list = field(default_factory=list)

    def compute_fingerprint(self) -> str:
        """Stable across line moves: rule + file + normalized sink snippet + source."""
        snip = " ".join((self.snippet or "").split())
        basis = "|".join([self.rule_id, self.file, snip, self.source or "", self.sink or ""])
        self.fingerprint = hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:24]
        return self.fingerprint

    def location(self) -> str:
        return f"{self.file}:{self.line}"

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


@dataclass
class FileStat:
    path: str
    language: str
    mode: str                    # ast | tree-sitter | lexical | skipped
    lines: int = 0
    error: Optional[str] = None


@dataclass
class ScanResult:
    root: str
    findings: list = field(default_factory=list)
    files: list = field(default_factory=list)        # [FileStat]
    errors: list = field(default_factory=list)
    duration_s: float = 0.0
    engine_version: str = ""
    rules_run: int = 0
    suppressed: list = field(default_factory=list)   # findings removed by suppressions
    layers: dict = field(default_factory=dict)       # name -> {"available": bool, "findings": n}

    @property
    def files_scanned(self) -> int:
        return sum(1 for f in self.files if f.mode != "skipped")

    def by_severity(self) -> dict:
        out: dict = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def coverage(self) -> dict:
        langs: dict = {}
        for f in self.files:
            e = langs.setdefault(f.language, {"files": 0, "lines": 0, "ast": 0, "tree-sitter": 0,
                                              "lexical": 0, "skipped": 0, "errors": 0})
            e["files"] += 1
            e["lines"] += f.lines
            e[f.mode] = e.get(f.mode, 0) + 1
            if f.error:
                e["errors"] += 1
        return langs

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "engine_version": self.engine_version,
            "duration_s": round(self.duration_s, 3),
            "rules_run": self.rules_run,
            "files_scanned": self.files_scanned,
            "coverage": self.coverage(),
            "summary": self.by_severity(),
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": len(self.suppressed),
            "layers": self.layers,
            "errors": self.errors,
        }
