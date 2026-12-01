"""Abstract values tracked by the taint interpreter.

An :class:`AV` is what the interpreter knows about one runtime value:

* ``taint``      — the set of :class:`Taint` labels (where attacker data came from)
* ``sanitized``  — sink kinds this value has been made safe for (``xss``, ``sqli`` ...;
                   ``*`` = every kind, e.g. after ``int()``)
* ``const``      — the concrete value when it is statically known (constant folding)
* ``items``      — element values of a list/array when the shape is known
* ``fields``     — key -> value of a dict / map / object when keys are constant
* ``typ``        — a best-effort type name used to resolve method calls
* ``trace``      — the path the taint took (source first), for the report

Values are immutable: every operation returns a new AV.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

UNKNOWN = object()          # "no constant known"
MAX_TRACE = 8
MAX_ITEMS = 64


@dataclass(frozen=True)
class Taint:
    kind: str               # remote | weakrand | local | file
    source: str             # human description, e.g. "request.args.get"
    file: str
    line: int


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    note: str


class AV:
    __slots__ = ("taint", "sanitized", "const", "items", "fields", "typ", "trace",
                 "elem", "flags")

    def __init__(self, taint=frozenset(), sanitized=frozenset(), const=UNKNOWN,
                 items=None, fields=None, typ=None, trace=(), elem=None, flags=frozenset()):
        self.taint = taint
        self.sanitized = sanitized
        self.const = const
        self.items = items          # tuple[AV] | None
        self.fields = fields        # dict[key, AV] | None
        self.typ = typ
        self.trace = trace
        self.elem = elem            # summary AV for unknown elements (containers)
        self.flags = flags          # misc facts: {"secure-cookie", "parser-unsafe", ...}

    # ------------------------------------------------------------- queries
    @property
    def tainted(self) -> bool:
        return bool(self.all_taint())

    def all_taint(self) -> frozenset:
        """Taint of the value including everything it contains."""
        t = self.taint
        if self.items:
            for it in self.items:
                t = t | it.all_taint()
        if self.fields:
            for v in self.fields.values():
                t = t | v.all_taint()
        if self.elem is not None:
            t = t | self.elem.all_taint()
        return t

    def deep_trace(self):
        if self.taint:
            return self.trace
        for v in list(self.items or ()) + list((self.fields or {}).values()) + (
                [self.elem] if self.elem is not None else []):
            if v.all_taint():
                return v.deep_trace()
        return self.trace

    def is_safe_for(self, kind: str) -> bool:
        return "*" in self.sanitized or kind in self.sanitized

    def has_const(self) -> bool:
        return self.const is not UNKNOWN

    # ------------------------------------------------------------- builders
    def replace(self, **kw) -> "AV":
        d = {k: getattr(self, k) for k in AV.__slots__}
        d.update(kw)
        return AV(**d)

    def with_step(self, file: str, line: int, note: str) -> "AV":
        if not self.taint and not self.tainted:
            return self
        tr = self.trace + (Step(file, line, note),)
        if len(tr) > MAX_TRACE:
            tr = tr[:2] + tr[-(MAX_TRACE - 2):]
        return self.replace(trace=tr)

    def sanitize(self, kinds) -> "AV":
        return self.replace(sanitized=self.sanitized | frozenset(kinds))

    def flatten(self) -> "AV":
        """Collapse a container into a scalar carrying all of its taint."""
        t = self.all_taint()
        if t == self.taint and self.items is None and self.fields is None and self.elem is None:
            return self
        san = self._contained_sanitized()
        return AV(taint=t, sanitized=san, const=UNKNOWN, typ=None,
                  trace=self.deep_trace(), flags=self.flags)

    def _contained_sanitized(self):
        """Sanitized kinds common to every tainted part of the value."""
        parts = [self] if self.taint else []
        for v in list(self.items or ()) + list((self.fields or {}).values()) + (
                [self.elem] if self.elem is not None else []):
            if v.all_taint():
                parts.append(v)
        if not parts:
            return self.sanitized
        s = None
        for p in parts:
            ps = p.sanitized if p.taint else p._contained_sanitized()
            s = ps if s is None else (s & ps)
        return s or frozenset()

    def __repr__(self):
        bits = []
        if self.taint:
            bits.append("T" + str(sorted({t.kind for t in self.taint})))
        if self.sanitized:
            bits.append("S" + str(sorted(self.sanitized)))
        if self.const is not UNKNOWN:
            bits.append(f"C={self.const!r}"[:40])
        if self.items is not None:
            bits.append(f"items={len(self.items)}")
        if self.fields is not None:
            bits.append(f"fields={list(self.fields)[:5]}")
        if self.typ:
            bits.append(f"typ={self.typ}")
        return "AV(" + " ".join(bits) + ")"


CLEAN = AV()


def const(v, typ: Optional[str] = None) -> AV:
    return AV(const=v, typ=typ)


def tainted(t: Taint, trace=()) -> AV:
    return AV(taint=frozenset([t]), trace=trace or (Step(t.file, t.line, f"source: {t.source}"),))


def union_scalar(values, typ=None) -> AV:
    """Scalar result that carries the taint of every input (string ops, unknown calls)."""
    taint = frozenset()
    trace = ()
    sans = None
    flags = frozenset()
    for v in values:
        if v is None:
            continue
        vt = v.all_taint()
        if vt:
            taint |= vt
            if not trace:
                trace = v.deep_trace()
            s = v.sanitized if v.taint else v._contained_sanitized()
            sans = s if sans is None else (sans & s)
        flags |= v.flags
    return AV(taint=taint, sanitized=(sans or frozenset()) if taint else frozenset(),
              trace=trace, typ=typ, flags=flags)


def join(a: Optional[AV], b: Optional[AV]) -> AV:
    if a is None:
        return b if b is not None else CLEAN
    if b is None or a is b:
        return a
    taint = a.taint | b.taint
    if a.taint and b.taint:
        san = a.sanitized & b.sanitized
    elif a.taint:
        san = a.sanitized
    elif b.taint:
        san = b.sanitized
    else:
        san = a.sanitized & b.sanitized
    c = a.const if (a.const is not UNKNOWN and b.const is not UNKNOWN and _eq(a.const, b.const)) else UNKNOWN
    items = None
    if a.items is not None and b.items is not None and len(a.items) == len(b.items):
        items = tuple(join(x, y) for x, y in zip(a.items, b.items))
    elif a.items is not None or b.items is not None:
        # shapes differ: summarize everything into elem
        pass
    fields = None
    if a.fields is not None and b.fields is not None:
        fields = {}
        for k in set(a.fields) | set(b.fields):
            fields[k] = join(a.fields.get(k), b.fields.get(k))
    elem = None
    if a.elem is not None or b.elem is not None:
        elem = join(a.elem, b.elem)
    if items is None and (a.items is not None or b.items is not None):
        summary = [x for x in (a.items or ()) + (b.items or ())]
        if summary:
            elem = join(elem, union_scalar(summary))
    typ = a.typ if a.typ == b.typ else (a.typ or b.typ)
    trace = a.trace if a.taint else (b.trace if b.taint else a.trace)
    return AV(taint=taint, sanitized=san, const=c, items=items, fields=fields, typ=typ,
              trace=trace, elem=elem, flags=a.flags | b.flags)


def _eq(x, y) -> bool:
    try:
        return type(x) is type(y) and x == y
    except Exception:
        return False


def join_all(values) -> AV:
    out = None
    for v in values:
        out = join(out, v)
    return out if out is not None else CLEAN
