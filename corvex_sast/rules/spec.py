"""Declarative language specs: sources, sinks, sanitizers, structural checks, type hints.

A pattern is a dotted name with optional ``*`` wildcards, matched against the call
site's *candidate names*: the import-resolved qualified name (``subprocess.run``),
the receiver-type name (``java.sql.Statement.executeQuery`` / ``Statement.executeQuery``)
and the bare method (``*.executeQuery``). Specs are indexed by their last segment so a
call is only compared with the specs for its method name.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..analysis.values import UNKNOWN


class _Pats:
    __slots__ = ("raw", "rx", "lasts")

    def __init__(self, patterns):
        if isinstance(patterns, str):
            patterns = [patterns]
        self.raw = list(patterns)
        self.rx = re.compile("|".join("(?:%s)" % fnmatch.translate(p) for p in self.raw))
        self.lasts = {(p[4:] if p.startswith("new ") else p).rsplit(".", 1)[-1] for p in self.raw}

    def match(self, cands) -> bool:
        rx = self.rx
        for c in cands:
            if c and rx.match(c):
                return True
        return False


@dataclass
class Source:
    patterns: object
    kind: str = "remote"
    desc: Optional[str] = None
    typ: Optional[str] = None          # type of the returned value
    when: Optional[Callable] = None
    into_arg: Optional[int] = None     # the source fills this argument (``rnd.nextBytes(buf)``)
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class Sink:
    patterns: object
    vuln: str
    args: Optional[tuple] = None       # positional arg indexes to check; None = all
    kwargs: tuple = ()                 # keyword names to check (Python / named args)
    receiver: bool = False             # a tainted receiver also counts
    accepts: tuple = ("remote",)       # taint kinds that make this sink fire
    when: Optional[Callable] = None    # extra condition on the call site
    desc: Optional[str] = None
    confidence: str = "high"
    pick: Optional[Callable] = None    # (cs) -> [AV] values to check (overrides args/kwargs)
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class Sanitizer:
    patterns: object
    kinds: tuple = ("*",)              # sink kinds made safe; "*" = all
    clean: bool = False                # result carries no taint at all (type conversion)
    args: Optional[tuple] = None       # which args are sanitized (default: all + receiver)
    when: Optional[Callable] = None
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class Check:
    """Structural (non-taint) call check. ``when(cs)`` returns a message or None."""
    patterns: object
    vuln: str
    when: Callable = None
    confidence: str = "high"
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class Returns:
    patterns: object
    typ: str
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class StoreSink:
    """Assignment sink: ``session[k] = v``, ``el.innerHTML = v``, ``res.Header = v``."""
    targets: object                    # patterns over the target's base path / qualified name
    vuln: str
    attr: Optional[str] = None         # attribute name being assigned (``innerHTML``) or None (subscript)
    accepts: tuple = ("remote",)
    desc: Optional[str] = None
    confidence: str = "high"
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.targets)


@dataclass
class Flagger:
    """Attach facts to the receiver or result: ``parser.setFeature(external_ges, True)``."""
    patterns: object
    fn: Callable = None                # (cs) -> set[str] | None
    target: str = "result"             # result | recv
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.patterns)


@dataclass
class StoreCheck:
    """Structural assignment check: ``aes.Mode = CipherMode.ECB``. ``fn(cs_like)`` -> message | None."""
    attr: str
    vuln: str
    fn: Callable = None
    targets: object = "*"
    confidence: str = "high"
    pats: _Pats = None

    def __post_init__(self):
        self.pats = _Pats(self.targets)


class _Index:
    def __init__(self, items):
        self.by_last: dict = {}
        self.wild: list = []
        for it in items:
            pats = it.pats
            for last in pats.lasts:
                if "*" in last or "?" in last or "[" in last:
                    if it not in self.wild:
                        self.wild.append(it)
                else:
                    self.by_last.setdefault(last, [])
                    if it not in self.by_last[last]:
                        self.by_last[last].append(it)

    def find(self, method: str, cands) -> list:
        out = []
        for it in self.by_last.get(method, ()):
            if it.pats.match(cands):
                out.append(it)
        for it in self.wild:
            if it.pats.match(cands):
                out.append(it)
        return out


@dataclass
class LangSpec:
    lang: str
    sources: list = field(default_factory=list)
    sinks: list = field(default_factory=list)
    sanitizers: list = field(default_factory=list)
    checks: list = field(default_factory=list)
    returns: list = field(default_factory=list)
    stores: list = field(default_factory=list)
    flaggers: list = field(default_factory=list)
    store_checks: list = field(default_factory=list)
    clean_calls: list = field(default_factory=list)      # patterns whose result is never tainted
    source_objects: dict = field(default_factory=dict)   # qualified name -> (kind, desc)
    sanitizer_name_rx: Optional[str] = None              # custom sanitizer function names -> kinds
    sanitizer_name_kinds: tuple = ("xss",)
    value_boolops: bool = False                           # `a or b` yields an operand (Python/JS)
    entry_params: Optional[Callable] = None              # (interp, func, module) -> {param: Taint}
    route_return_xss: Optional[Callable] = None          # (func) -> bool : return value is an HTTP body
    clean_attr: Optional[Callable] = None                # (ctx, obj_av, attr) -> True if attr is not attacker data
    source_attr: Optional[Callable] = None               # (ctx, obj_av, attr) -> (kind, desc) if attr is input
    entry_typ: Optional[str] = None                      # type given to tainted entry parameters without one
    engine_kinds: tuple = ()                             # kinds the engine reports outside sinks/checks
    _idx: dict = field(default_factory=dict)
    modelled_types: frozenset = frozenset()

    def build(self) -> "LangSpec":
        self._idx = {
            "src": _Index(self.sources),
            "sink": _Index(self.sinks),
            "san": _Index(self.sanitizers),
            "chk": _Index(self.checks),
            "ret": _Index(self.returns),
            "clean": _Index([Returns(p, "") for p in self.clean_calls]),
            "flag": _Index(self.flaggers),
        }
        self._san_rx = re.compile(self.sanitizer_name_rx, re.I) if self.sanitizer_name_rx else None
        # receiver types the spec models by name (``sqlite3.Connection`` in ``sqlite3.Connection.execute``)
        mt = set()
        for items in (self.sources, self.sinks, self.sanitizers, self.checks):
            for it in items:
                for p in it.pats.raw:
                    p = p[4:] if p.startswith("new ") else p
                    if "*" in p or p.startswith("$") or "." not in p:
                        continue
                    mt.add(p.rsplit(".", 1)[0])
        self.modelled_types = frozenset(mt)
        return self

    def models_type(self, typ: str) -> bool:
        return bool(typ) and typ in self.modelled_types

    def find(self, cat: str, method: str, cands) -> list:
        return self._idx[cat].find(method, cands)

    def custom_sanitizer(self, name: str):
        if self._san_rx and name and self._san_rx.search(name):
            return self.sanitizer_name_kinds
        return None

    @property
    def rule_count(self) -> int:
        return len(self.sinks) + len(self.checks) + len(self.stores)


# --------------------------------------------------------------- condition helpers
def kw_const(cs, name, default=UNKNOWN):
    v = cs.kwargs.get(name)
    if v is None:
        return default
    return v.const


def arg_const(cs, i, default=UNKNOWN):
    if i < len(cs.args):
        return cs.args[i].const
    return default


def kw_or_arg_const(cs, name, i, default=UNKNOWN):
    if name in cs.kwargs:
        return cs.kwargs[name].const
    if i is not None and i < len(cs.args):
        return cs.args[i].const
    return default


def is_true(v) -> bool:
    return v is True or (isinstance(v, (int, float)) and not isinstance(v, bool) and v != 0) or \
        (isinstance(v, str) and v.lower() in ("true", "1", "yes"))


def is_false(v) -> bool:
    return v is False or v == 0 or (isinstance(v, str) and v.lower() in ("false", "0", "no"))
