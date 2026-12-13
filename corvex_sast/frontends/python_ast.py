"""Python frontend: stdlib ``ast`` -> IR (no third-party dependency)."""
from __future__ import annotations

import ast
import warnings
import sys

from .. import ir

_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
        ast.In: "in", ast.NotIn: "notin", ast.Is: "is", ast.IsNot: "isnot"}
_BIN = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%",
        ast.Pow: "**", ast.LShift: "<<", ast.RShift: ">>", ast.BitAnd: "&", ast.BitOr: "|",
        ast.BitXor: "^", ast.MatMult: "@"}


def module_name(relpath: str) -> str:
    p = relpath.replace("\\", "/")
    if p.endswith(".py"):
        p = p[:-3]
    if p.endswith("/__init__"):
        p = p[: -len("/__init__")]
    return p.strip("/").replace("/", ".")


def parse(source: str, relpath: str) -> ir.Module:
    with warnings.catch_warnings():              # warnings about the scanned code are not ours to print
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source, filename=relpath)   # SyntaxError propagates to the caller
    return Lowerer(relpath, source).lower_module(tree)


class Lowerer:
    def __init__(self, relpath: str, source: str):
        self.path = relpath.replace("\\", "/")
        self.mod = ir.Module(path=self.path, lang="python", name=module_name(self.path), source=source,
                             lines=source.splitlines(), parse_mode="ast")
        self.pkg = self.mod.name if self.path.endswith("__init__.py") else self.mod.name.rpartition(".")[0]
        self.scope = []          # qualname parts (classes / functions)
        self.cls_stack = []

    # ------------------------------------------------------------------ helpers
    def loc(self, n) -> ir.Loc:
        return ir.Loc(getattr(n, "lineno", 0) or 0, getattr(n, "col_offset", 0) or 0,
                      getattr(n, "end_lineno", 0) or 0, getattr(n, "end_col_offset", 0) or 0)

    def qual(self, name):
        parts = [self.mod.name] + self.scope + [name]
        return ".".join(p for p in parts if p)

    # ------------------------------------------------------------------ module
    def lower_module(self, tree) -> ir.Module:
        body = self.stmts(tree.body)
        top = ir.Function(name="<module>", qualname=self.qual("<module>"), params=[], body=body,
                          file=self.path, lang="python", loc=ir.Loc(1))
        self.mod.toplevel = top
        return self.mod

    def add_import(self, node):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    self.mod.imports[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    self.mod.imports.setdefault(top, top)
        else:
            base = node.module or ""
            if node.level:
                parts = self.pkg.split(".") if self.pkg else []
                if node.level > 1:
                    parts = parts[: len(parts) - (node.level - 1)]
                base = ".".join([p for p in parts if p] + ([base] if base else []))
            for a in node.names:
                if a.name == "*":
                    continue
                self.mod.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

    # ------------------------------------------------------------------ statements
    def stmts(self, nodes) -> list:
        out = []
        for n in nodes:
            r = self.stmt(n)
            if r is None:
                continue
            if isinstance(r, list):
                out.extend(r)
            else:
                out.append(r)
        return out

    def stmt(self, n):
        L = self.loc(n)
        t = type(n)
        if t in (ast.Import, ast.ImportFrom):
            self.add_import(n)
            return None
        if t in (ast.FunctionDef, ast.AsyncFunctionDef):
            fn = self.function(n)
            return ir.Assign([ir.Name(n.name, L)], ir.Lambda(fn, L), L)
        if t is ast.ClassDef:
            self.classdef(n)
            return None
        if t is ast.Assign:
            return ir.Assign([self.target(x) for x in n.targets], self.expr(n.value), L)
        if t is ast.AnnAssign:
            if n.value is None:
                return None
            return ir.Assign([self.target(n.target)], self.expr(n.value), L,
                             decl_type=_ann(n.annotation))
        if t is ast.AugAssign:
            return ir.Assign([self.target(n.target)], self.expr(n.value), L, aug_op=_BIN.get(type(n.op), "+"))
        if t is ast.Expr:
            return ir.ExprStmt(self.expr(n.value), L)
        if t is ast.If:
            return ir.If(self.expr(n.test), self.stmts(n.body), self.stmts(n.orelse), L)
        if t in (ast.For, ast.AsyncFor):
            return ir.Loop(self.stmts(n.body), target=self.target(n.target), iter=self.expr(n.iter),
                           orelse=self.stmts(n.orelse), loc=L)
        if t is ast.While:
            return ir.Loop(self.stmts(n.body), test=self.expr(n.test), orelse=self.stmts(n.orelse), loc=L)
        if t is ast.Return:
            return ir.Return(self.expr(n.value) if n.value is not None else None, L)
        if t is ast.Raise:
            return ir.Raise(self.expr(n.exc) if n.exc is not None else None, L)
        if t is ast.Break:
            return ir.Break(L)
        if t is ast.Continue:
            return ir.Continue(L)
        if t is ast.Try or t.__name__ == "TryStar":
            handlers = [(h.name, self.stmts(h.body)) for h in n.handlers]
            return ir.Try(self.stmts(n.body), handlers, self.stmts(n.orelse), self.stmts(n.finalbody), L)
        if t in (ast.With, ast.AsyncWith):
            pre = []
            for it in n.items:
                v = self.expr(it.context_expr)
                if it.optional_vars is not None:
                    pre.append(ir.Assign([self.target(it.optional_vars)], v, L))
                else:
                    pre.append(ir.ExprStmt(v, L))
            return pre + self.stmts(n.body)
        if t.__name__ == "Match":
            return self.match(n)
        if t is ast.Assert:
            return ir.ExprStmt(self.expr(n.test), L)
        if t is ast.Delete:
            return None
        return None

    def match(self, n):
        cases = []
        for c in n.cases:
            pats = self.pattern(c.pattern)
            guard = self.expr(c.guard) if c.guard is not None else None
            cases.append((pats, guard, self.stmts(c.body)))
        return ir.Switch(self.expr(n.subject), cases, self.loc(n), fallthrough=False)

    def pattern(self, p):
        name = type(p).__name__
        if name == "MatchValue":
            return [self.expr(p.value)]
        if name == "MatchSingleton":
            return [ir.Const(p.value)]
        if name == "MatchOr":
            out = []
            for q in p.patterns:
                r = self.pattern(q)
                if r is None:
                    return None
                out.extend(r)
            return out
        if name == "MatchAs" and p.pattern is None:
            return None                       # wildcard / capture: default case
        return [ir.Opaque([], "pattern")]

    def function(self, n) -> ir.Function:
        qn = self.qual(n.name)
        self.scope.append(n.name)
        params = []
        a = n.args
        pos = list(getattr(a, "posonlyargs", [])) + list(a.args)
        defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
        for arg, d in zip(pos, defaults):
            params.append(ir.Param(arg.arg, _ann(arg.annotation), self.expr(d) if d is not None else None))
        if a.vararg:
            params.append(ir.Param("*" + a.vararg.arg))
        for arg, d in zip(a.kwonlyargs, a.kw_defaults):
            params.append(ir.Param(arg.arg, _ann(arg.annotation), self.expr(d) if d is not None else None))
        if a.kwarg:
            params.append(ir.Param("**" + a.kwarg.arg))
        body = self.stmts(n.body)
        self.scope.pop()
        fn = ir.Function(name=n.name, qualname=qn, params=params, body=body, file=self.path, lang="python",
                         loc=self.loc(n), decorators=[self.expr(d) for d in n.decorator_list],
                         cls=self.cls_stack[-1] if self.cls_stack and self.scope and
                         self.scope[-1] == self.cls_stack[-1].rsplit(".", 1)[-1] else None,
                         return_type=_ann(n.returns))
        self.mod.functions.append(fn)
        if fn.cls:
            ci = self.mod.classes.get(fn.cls)
            if ci is not None:
                ci.methods.setdefault(n.name, []).append(fn)
        return fn

    def classdef(self, n):
        qn = self.qual(n.name)
        ci = ir.ClassInfo(name=n.name, qualname=qn, bases=[_dotted(b) or "" for b in n.bases],
                          file=self.path, loc=self.loc(n))
        self.mod.classes[qn] = ci
        self.scope.append(n.name)
        self.cls_stack.append(qn)
        for s in n.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function(s)
            elif isinstance(s, ast.Assign):
                for tg in s.targets:
                    if isinstance(tg, ast.Name):
                        ci.field_inits[tg.id] = self.expr(s.value)
            elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                ci.fields[s.target.id] = _ann(s.annotation)
                if s.value is not None:
                    ci.field_inits[s.target.id] = self.expr(s.value)
            elif isinstance(s, ast.ClassDef):
                self.classdef(s)
            elif isinstance(s, (ast.Import, ast.ImportFrom)):
                self.add_import(s)
        self.cls_stack.pop()
        self.scope.pop()

    # ------------------------------------------------------------------ expressions
    def target(self, n):
        t = type(n)
        if t is ast.Name:
            return ir.Name(n.id, self.loc(n))
        if t is ast.Attribute:
            return ir.Attr(self.expr(n.value), n.attr, self.loc(n))
        if t is ast.Subscript:
            return self.subscript(n)
        if t in (ast.Tuple, ast.List):
            return ir.ListLit([self.target(e) for e in n.elts], self.loc(n))
        if t is ast.Starred:
            return self.target(n.value)
        return ir.Opaque([], "target", self.loc(n))

    def subscript(self, n):
        sl = n.slice
        if sys.version_info < (3, 9) and isinstance(sl, ast.Index):  # pragma: no cover
            sl = sl.value
        if isinstance(sl, ast.Slice):
            return ir.Index(self.expr(n.value), None, self.loc(n),
                            slice=(self.expr(sl.lower) if sl.lower else None,
                                   self.expr(sl.upper) if sl.upper else None,
                                   self.expr(sl.step) if sl.step else None))
        return ir.Index(self.expr(n.value), self.expr(sl), self.loc(n))

    def expr(self, n):
        if n is None:
            return None
        L = self.loc(n)
        t = type(n)
        if t is ast.Constant:
            v = n.value
            if v is Ellipsis:
                v = None
            return ir.Const(v, L)
        if t is ast.Name:
            if n.id in ("True", "False", "None"):  # pragma: no cover (py<3.8)
                return ir.Const({"True": True, "False": False, "None": None}[n.id], L)
            return ir.Name(n.id, L)
        if t is ast.Attribute:
            return ir.Attr(self.expr(n.value), n.attr, L)
        if t is ast.Subscript:
            return self.subscript(n)
        if t is ast.Call:
            args = []
            star = False
            for a in n.args:
                if isinstance(a, ast.Starred):
                    star = True
                    args.append(self.expr(a.value))
                else:
                    args.append(self.expr(a))
            kwargs = {}
            for k in n.keywords:
                if k.arg is None:
                    kwargs["**"] = self.expr(k.value)
                else:
                    kwargs[k.arg] = self.expr(k.value)
            return ir.Call(self.expr(n.func), args, kwargs, L, star=star)
        if t is ast.BinOp:
            return ir.BinOp(_BIN.get(type(n.op), "?"), self.expr(n.left), self.expr(n.right), L)
        if t is ast.BoolOp:
            return ir.BoolOp("and" if isinstance(n.op, ast.And) else "or", [self.expr(v) for v in n.values], L)
        if t is ast.UnaryOp:
            if isinstance(n.op, ast.Not):
                return ir.Not(self.expr(n.operand), L)
            return ir.UnaryOp({ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}.get(type(n.op), "?"),
                              self.expr(n.operand), L)
        if t is ast.Compare:
            parts = []
            left = n.left
            for op, right in zip(n.ops, n.comparators):
                parts.append(ir.Compare(_CMP.get(type(op), "=="), self.expr(left), self.expr(right), L))
                left = right
            return parts[0] if len(parts) == 1 else ir.BoolOp("and", parts, L)
        if t is ast.IfExp:
            return ir.Cond(self.expr(n.test), self.expr(n.body), self.expr(n.orelse), L)
        if t is ast.JoinedStr:
            parts = []
            for v in n.values:
                if isinstance(v, ast.FormattedValue):
                    parts.append(self.expr(v.value))
                else:
                    parts.append(self.expr(v))
            return ir.Concat(parts, L)
        if t is ast.FormattedValue:
            return self.expr(n.value)
        if t in (ast.List, ast.Tuple, ast.Set):
            return ir.ListLit([self.expr(e) for e in n.elts], L)
        if t is ast.Dict:
            return ir.DictLit([self.expr(k) if k is not None else None for k in n.keys],
                              [self.expr(v) for v in n.values], L)
        if t in (ast.ListComp, ast.SetComp, ast.GeneratorExp):
            kids = [self.expr(g.iter) for g in n.generators] + [self.expr(n.elt)]
            return ir.Opaque(kids, "comprehension", L)
        if t is ast.DictComp:
            kids = [self.expr(g.iter) for g in n.generators] + [self.expr(n.key), self.expr(n.value)]
            return ir.Opaque(kids, "comprehension", L)
        if t is ast.Lambda:
            fn = ir.Function(name="<lambda>", qualname=self.qual("<lambda>"),
                             params=[ir.Param(a.arg) for a in n.args.args],
                             body=[ir.Return(self.expr(n.body), L)], file=self.path, lang="python", loc=L)
            return ir.Lambda(fn, L)
        if t is ast.Starred:
            return self.expr(n.value)
        if t is ast.Await:
            return self.expr(n.value)
        if t.__name__ == "NamedExpr":
            return self.expr(n.value)
        if t in (ast.Yield, ast.YieldFrom):
            return ir.Opaque([self.expr(n.value)] if n.value is not None else [], "yield", L)
        kids = []
        for _, v in ast.iter_fields(n):
            if isinstance(v, ast.expr):
                kids.append(self.expr(v))
        return ir.Opaque(kids, t.__name__, L)


def _dotted(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _dotted(n.value)
        return f"{b}.{n.attr}" if b else None
    if isinstance(n, ast.Subscript):
        return _dotted(n.value)
    return None


def _ann(n):
    if n is None:
        return None
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    return _dotted(n)
