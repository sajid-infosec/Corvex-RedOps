"""Normalized finding model used by every analyzer so results can be
aggregated, de-duplicated and scored consistently.

A finding is reported once per *place it matters* (an origin for site-wide
configuration, an endpoint for endpoint-specific issues) and carries the
individual URLs it was seen at in ``extra["instances"]`` (capped) with the total
in ``extra["count"]`` — so a missing header on 400 pages is one finding, not 400.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"tentative": 0, "firm": 1, "certain": 2}
MAX_INSTANCES = 20


@dataclass
class Finding:
    id: str                       # stable slug, e.g. "missing-hsts"
    title: str
    severity: str                 # info | low | medium | high | critical
    confidence: str = "firm"      # tentative | firm | certain
    category: str = "passive"     # config | secret | auth | surface | transport | disclosure | patch
    location: str = ""            # url / endpoint / origin where it applies
    evidence: str = ""            # short, redacted evidence snippet
    remediation: str = ""
    passive: bool = True          # True = detected without sending payloads
    extra: dict = field(default_factory=dict)
    cwe: str = ""                 # e.g. "CWE-319"
    owasp: str = ""               # OWASP Top 10 2021 id, e.g. "A02:2021"

    @property
    def rank(self) -> tuple[int, int]:
        return (SEVERITY_ORDER.get(self.severity, 0),
                CONFIDENCE_ORDER.get(self.confidence, 0))

    def to_dict(self) -> dict:
        return asdict(self)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse findings with the same (id, location), keeping the strongest and
    merging their instance lists."""
    best: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.id, f.location)
        cur = best.get(key)
        if cur is None:
            best[key] = f
            continue
        winner, other = (f, cur) if f.rank > cur.rank else (cur, f)
        inst = list(dict.fromkeys((winner.extra.get("instances") or [])
                                  + (other.extra.get("instances") or [])))
        if inst:
            winner.extra["instances"] = inst[:MAX_INSTANCES]
            winner.extra["count"] = max(len(inst), winner.extra.get("count", 0)
                                        + other.extra.get("count", 0))
        best[key] = winner
    return sorted(best.values(), key=lambda f: (f.rank, f.id), reverse=True)


class Aggregator:
    """Collects raw hits keyed by (rule id, place) and emits one Finding each."""

    def __init__(self):
        self._items: dict[tuple[str, str], Finding] = {}
        self._inst: dict[tuple[str, str], list[str]] = {}
        self._count: dict[tuple[str, str], int] = {}

    def add(self, f: Finding, instance: str = "") -> None:
        key = (f.id, f.location)
        cur = self._items.get(key)
        if cur is None or f.rank > cur.rank:
            self._items[key] = f
        self._count[key] = self._count.get(key, 0) + 1
        if instance:
            lst = self._inst.setdefault(key, [])
            if instance not in lst and len(lst) < MAX_INSTANCES:
                lst.append(instance)

    def findings(self) -> list[Finding]:
        out = []
        for key, f in self._items.items():
            inst = self._inst.get(key, [])
            if inst:
                f.extra = dict(f.extra, instances=inst, count=self._count.get(key, len(inst)))
            out.append(f)
        return sorted(out, key=lambda f: (f.rank, f.id), reverse=True)
