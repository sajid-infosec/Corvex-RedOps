"""Shared tree-sitter plumbing for the grammar-based frontends."""
from __future__ import annotations

import importlib
import re

from .. import ir

_GRAMMARS = {
    "python": ("tree_sitter_python", "language"),
    "java": ("tree_sitter_java", "language"),
    "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "php": ("tree_sitter_php", "language_php"),
    "go": ("tree_sitter_go", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
}
_LANGS: dict = {}
_PARSERS: dict = {}


def language(lang: str):
    if lang in _LANGS:
        return _LANGS[lang]
    L = None
    try:
        import tree_sitter as ts
        modname, fn = _GRAMMARS[lang]
        mod = importlib.import_module(modname)
        L = ts.Language(getattr(mod, fn)())
    except Exception:
        L = None
    _LANGS[lang] = L
    return L


def parser(lang: str):
    p = _PARSERS.get(lang)
    if p is None:
        import tree_sitter as ts
        L = language(lang)
        if L is None:
            raise RuntimeError(f"tree-sitter grammar for {lang} is not installed")
        try:
            p = ts.Parser(L)
        except TypeError:                     # older py-tree-sitter API
            p = ts.Parser()
            p.set_language(L)
        _PARSERS[lang] = p
    return p


def parse_tree(source: str, lang: str):
    data = source.encode("utf-8", "replace")
    return parser(lang).parse(data), data


class TSLowerer:
    """Base class: helpers every grammar lowering uses."""

    lang = ""

    def __init__(self, relpath: str, source: str, data: bytes):
        self.path = relpath.replace("\\", "/")
        self.data = data
        self.mod = ir.Module(path=self.path, lang=self.lang, source=source, lines=source.splitlines(),
                             parse_mode="tree-sitter")
        self.depth = 0

    # ------------------------------------------------------------------ helpers
    def text(self, n) -> str:
        if n is None:
            return ""
        return self.data[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def loc(self, n) -> ir.Loc:
        if n is None:
            return ir.NOLOC
        (r1, c1), (r2, c2) = n.start_point, n.end_point
        return ir.Loc(r1 + 1, c1, r2 + 1, c2)

    @staticmethod
    def f(n, name):
        return n.child_by_field_name(name) if n is not None else None

    @staticmethod
    def fs(n, name):
        if n is None:
            return []
        try:
            return list(n.children_by_field_name(name))
        except Exception:
            return [c for c in [n.child_by_field_name(name)] if c is not None]

    @staticmethod
    def named(n):
        return [c for c in n.named_children if c.type not in ("comment", "line_comment", "block_comment")] \
            if n is not None else []

    def opaque(self, n):
        kids = []
        for c in self.named(n):
            e = self.expr(c)
            if e is not None:
                kids.append(e)
        return ir.Opaque(kids, n.type, self.loc(n))

    def expr(self, n):                       # pragma: no cover - overridden
        raise NotImplementedError

    def collect_comments(self, root):
        """line -> comment text, for inline suppressions."""
        stack = [root]
        while stack:
            n = stack.pop()
            if "comment" in n.type:
                self.mod.comments[n.start_point[0] + 1] = self.text(n)
                continue
            if n.child_count:
                stack.extend(n.children)


_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0", "\\": "\\", "'": "'", '"': '"',
        "v": "\v", "a": "\a", "e": "\x1b", "$": "$", "`": "`", "/": "/"}


def unescape(s: str) -> str:
    def rep(m):
        g = m.group(1)
        if g[0] in ("u", "x"):
            try:
                return chr(int(g[1:], 16))
            except ValueError:
                return g
        return _ESC.get(g, g)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", rep, s, flags=re.S)


def strip_generics(t: str) -> str:
    return re.sub(r"<.*>", "", t or "").strip()
