"""Cross-file index: functions, classes, module globals and config values."""
from __future__ import annotations

import os
import re

from .. import ir


class Project:
    def __init__(self, modules: list, root: str = ""):
        self.root = root
        self.modules = modules
        self.api_operations: dict = {}          # spec-dispatched handlers (analysis.openapi)
        self.by_qual: dict = {}
        self.by_name: dict = {}
        self.classes: dict = {}
        self.classes_by_name: dict = {}
        self.module_by_name: dict = {}
        self.globals: dict = {}          # module name -> {var: AV}
        self.properties: dict = {}       # key -> value from *.properties
        self.subclasses: dict = {}       # simple base name -> [ClassInfo]
        for m in modules:
            self.add_module(m)

    def add_module(self, m: ir.Module):
        if m.name:
            self.module_by_name.setdefault(m.name, m)
        for f in m.functions:
            self.by_qual.setdefault(f.qualname, []).append(f)
            self.by_name.setdefault(f.name, []).append(f)
        for q, c in list(m.classes.items()):
            prev = self.classes.get(q)
            if prev is not None and prev is not c and m.lang in _SPLIT_TYPES:
                # a C# partial class (page code + designer file) or a Go type whose methods sit
                # in another file of the package: one type, so its members are merged
                for b in _merge_class(prev, c):
                    self.subclasses.setdefault(_simple(b), []).append(prev)
                m.classes[q] = prev
                continue
            self.classes[q] = c
            self.classes_by_name.setdefault(c.name, []).append(c)
            for b in c.bases:
                self.subclasses.setdefault(_simple(b), []).append(c)

    # ------------------------------------------------------------------ lookups
    def functions(self, qual: str) -> list:
        return self.by_qual.get(qual, [])

    def find_class(self, name: str):
        if not name:
            return None
        c = self.classes.get(name)
        if c is not None:
            return c
        cands = self.classes_by_name.get(_simple(name))
        if cands and len(cands) == 1:
            return cands[0]
        if cands:
            # prefer a candidate whose qualname ends with the given dotted name
            for c in cands:
                if c.qualname.endswith(name):
                    return c
            return cands[0]
        return None

    def methods(self, cls_name: str, method: str, nargs: int | None = None, _seen=None) -> list:
        """Methods named ``method`` on class ``cls_name`` or its bases (first hit wins)."""
        c = self.find_class(cls_name)
        if c is None:
            return []
        _seen = _seen or set()
        if c.qualname in _seen:
            return []
        _seen.add(c.qualname)
        ms = c.methods.get(method) or []
        if ms:
            return _by_arity(ms, nargs)
        for b in c.bases:
            r = self.methods(b, method, nargs, _seen)
            if r:
                return r
        return []

    def implementations(self, base: str, method: str, nargs: int | None = None) -> list:
        out = []
        for c in self.subclasses.get(_simple(base), []):
            out.extend(_by_arity(c.methods.get(method) or [], nargs))
        return out

    def load_properties(self, root: str, files: list):
        for rel in files:
            path = os.path.join(root, rel)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line or line[0] in "#!":
                            continue
                        m = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", line)
                        if m:
                            self.properties.setdefault(m.group(1), m.group(2).strip())
            except OSError:
                continue


def _simple(name: str) -> str:
    name = re.sub(r"<.*>", "", name or "")
    return name.rsplit(".", 1)[-1]


_SPLIT_TYPES = ("csharp", "go")


def _merge_class(into: ir.ClassInfo, part: ir.ClassInfo) -> list:
    """Fold ``part`` (another file's share of the same type) into ``into``; return new bases."""
    for name, ty in part.fields.items():
        if name not in into.fields or not into.fields[name]:
            into.fields[name] = ty
            into.field_files[name] = part.file
    for name, init in part.field_inits.items():
        if name not in into.field_inits:
            into.field_inits[name] = init
            into.field_files[name] = part.file
    for name, fns in part.methods.items():
        have = into.methods.setdefault(name, [])
        have.extend(f for f in fns if f not in have)
    added = [b for b in part.bases if b not in into.bases]
    into.bases.extend(added)
    into.annotations.extend(a for a in part.annotations if a not in into.annotations)
    return added


def _by_arity(ms: list, nargs):
    if nargs is None or len(ms) <= 1:
        return list(ms)
    exact = [m for m in ms if _arity_ok(m, nargs)]
    return exact or list(ms)


def _arity_ok(f: ir.Function, n: int) -> bool:
    params = [p for p in f.params if p.name not in ("self", "cls")] if f.lang == "python" else f.params
    req = sum(1 for p in params if p.default is None and not p.name.startswith("*"))
    var = any(p.name.startswith("*") or (p.type or "").endswith("...") for p in params)
    return req <= n and (var or n <= len(params))
