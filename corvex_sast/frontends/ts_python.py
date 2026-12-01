"""Python frontend on tree-sitter-python: used when the running interpreter's ``ast`` cannot
parse a file (e.g. Python 3.12 f-string syntax on a 3.10 / 3.11 runtime). Produces the same
IR as :mod:`corvex_sast.frontends.python_ast`."""
from __future__ import annotations

from .. import ir
from .python_ast import module_name
from .ts_base import TSLowerer, parse_tree, unescape

_CMP = {"==": "==", "!=": "!=", "<": "<", ">": ">", "<=": "<=", ">=": ">=", "in": "in", "not in": "notin",
        "is": "is", "is not": "isnot", "<>": "!="}


def parse(source: str, relpath: str, lang: str = "python") -> ir.Module:
    tree, data = parse_tree(source, "python")
    return PyTSLowerer(relpath, source, data).lower(tree.root_node)


class PyTSLowerer(TSLowerer):
    lang = "python"

    def __init__(self, relpath, source, data):
        super().__init__(relpath, source, data)
        self.mod.name = module_name(self.path)
        self.pkg = self.mod.name if self.path.endswith("__init__.py") else self.mod.name.rpartition(".")[0]
        self.scope = []
        self.cls_stack = []

    def qual(self, name):
        return ".".join(p for p in [self.mod.name] + self.scope + [name] if p)

    def lower(self, root):
        self.collect_comments(root)
        body = self.stmts(self.named(root))
        self.mod.toplevel = ir.Function(name="<module>", qualname=self.qual("<module>"), params=[], body=body,
                                        file=self.path, lang="python", loc=ir.Loc(1))
        return self.mod

    # ------------------------------------------------------------------ statements
    def stmts(self, nodes):
        out = []
        for n in nodes:
            r = self.stmt(n)
            if r is None:
                continue
            out.extend(r if isinstance(r, list) else [r])
        return out

    def block(self, n):
        if n is None:
            return []
        if n.type == "block":
            return self.stmts(self.named(n))
        return self.stmts([n])

    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t in ("import_statement", "import_from_statement", "future_import_statement"):
            self.imports(n)
            return None
        if t == "decorated_definition":
            decs = [self.expr(self.named(d)[0]) for d in self.named(n) if d.type == "decorator" and self.named(d)]
            d = self.f(n, "definition")
            if d is None:
                return None
            if d.type == "function_definition":
                fn = self.function(d, decs)
                return ir.Assign([ir.Name(fn.name, L)], ir.Lambda(fn, L), L)
            if d.type == "class_definition":
                self.classdef(d)
            return None
        if t == "function_definition":
            fn = self.function(n, [])
            return ir.Assign([ir.Name(fn.name, L)], ir.Lambda(fn, L), L)
        if t == "class_definition":
            self.classdef(n)
            return None
        if t == "expression_statement":
            kids = self.named(n)
            if not kids:
                return None
            k = kids[0]
            if k.type == "assignment":
                return self.assignment(k)
            if k.type == "augmented_assignment":
                op = self.text(self.f(k, "operator")).rstrip("=")
                return ir.Assign([self.target(self.f(k, "left"))], self.expr(self.f(k, "right")), L, aug_op=op)
            return ir.ExprStmt(self.expr(k), L)
        if t == "if_statement":
            return self.if_stmt(n)
        if t == "for_statement":
            alt = self.f(n, "alternative")
            return ir.Loop(self.block(self.f(n, "body")), target=self.target(self.f(n, "left")),
                           iter=self.expr(self.f(n, "right")),
                           orelse=self.block(self.f(alt, "body")) if alt is not None else [], loc=L)
        if t == "while_statement":
            alt = self.f(n, "alternative")
            return ir.Loop(self.block(self.f(n, "body")), test=self.expr(self.f(n, "condition")),
                           orelse=self.block(self.f(alt, "body")) if alt is not None else [], loc=L)
        if t == "return_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
        if t == "raise_statement":
            kids = self.named(n)
            return ir.Raise(self.expr(kids[0]) if kids else None, L)
        if t == "break_statement":
            return ir.Break(L)
        if t == "continue_statement":
            return ir.Continue(L)
        if t == "try_statement":
            handlers, orelse, fin = [], [], []
            for c in self.named(n):
                if c.type in ("except_clause", "except_group_clause"):
                    name = None
                    body = None
                    for k in self.named(c):
                        if k.type == "as_pattern":
                            al = self.f(k, "alias")
                            if al is not None:
                                name = self.text(al).strip()
                        elif k.type == "block":
                            body = k
                    handlers.append((name, self.block(body)))
                elif c.type == "else_clause":
                    orelse = self.block(self.f(c, "body"))
                elif c.type == "finally_clause":
                    for k in self.named(c):
                        if k.type == "block":
                            fin = self.block(k)
            return ir.Try(self.block(self.f(n, "body")), handlers, orelse, fin, L)
        if t == "with_statement":
            pre = []
            for c in self.named(n):
                if c.type == "with_clause":
                    for item in self.named(c):
                        v = self.f(item, "value")
                        if v is None:
                            continue
                        if v.type == "as_pattern":
                            kids = self.named(v)
                            al = self.f(v, "alias")
                            val = self.expr(kids[0]) if kids else ir.Const(None)
                            tgt = self.target(self.named(al)[0]) if al is not None and self.named(al) else None
                            pre.append(ir.Assign([tgt], val, L) if tgt is not None else ir.ExprStmt(val, L))
                        else:
                            pre.append(ir.ExprStmt(self.expr(v), L))
            return pre + self.block(self.f(n, "body"))
        if t == "match_statement":
            cases = []
            body = self.f(n, "body")
            for c in self.named(body):
                if c.type != "case_clause":
                    continue
                pats = None
                guard = None
                for k in self.named(c):
                    if k.type == "case_pattern":
                        pats = self.pattern(k)
                    elif k.type == "if_clause":
                        ks = self.named(k)
                        guard = self.expr(ks[0]) if ks else None
                cases.append((pats, guard, self.block(self.f(c, "consequence"))))
            return ir.Switch(self.expr(self.f(n, "subject")), cases, L, fallthrough=False)
        if t == "assert_statement":
            kids = self.named(n)
            return ir.ExprStmt(self.expr(kids[0]), L) if kids else None
        return None

    def pattern(self, p):
        kids = self.named(p)
        if not kids:
            return None                                     # `case _:`
        k = kids[0]
        if k.type == "union_pattern":
            out = []
            for x in self.named(k):
                if x.type in ("string", "integer", "float", "true", "false", "none", "concatenated_string"):
                    out.append(self.expr(x))
                else:
                    return [ir.Opaque([], "pattern")]
            return out
        if k.type in ("string", "integer", "float", "true", "false", "none", "concatenated_string"):
            return [self.expr(k)]
        if k.type == "dotted_name" and self.text(k) == "_":
            return None
        if k.type == "identifier":
            return None
        return [ir.Opaque([], "pattern")]

    def if_stmt(self, n):
        L = self.loc(n)
        alts = self.fs(n, "alternative")
        return ir.If(self.expr(self.f(n, "condition")), self.block(self.f(n, "consequence")), self._alts(alts), L)

    def _alts(self, alts):
        if not alts:
            return []
        a = alts[0]
        if a.type == "elif_clause":
            return [ir.If(self.expr(self.f(a, "condition")), self.block(self.f(a, "consequence")),
                          self._alts(alts[1:]), self.loc(a))]
        return self.block(self.f(a, "body"))

    def assignment(self, k):
        L = self.loc(k)
        targets = []
        cur = k
        # chained a = b = value
        while cur is not None and cur.type == "assignment":
            targets.append(self.target(self.f(cur, "left")))
            nxt = self.f(cur, "right")
            if nxt is not None and nxt.type == "assignment":
                cur = nxt
                continue
            ty = self.f(cur, "type")
            if nxt is None:
                return None
            return ir.Assign(targets, self.expr(nxt), L, decl_type=self.text(ty) if ty is not None else None)
        return None

    def imports(self, n):
        if n.type == "import_statement":
            for c in self.named(n):
                if c.type == "aliased_import":
                    self.mod.imports[self.text(self.f(c, "alias"))] = self.text(self.f(c, "name"))
                elif c.type == "dotted_name":
                    top = self.text(c).split(".")[0]
                    self.mod.imports.setdefault(top, top)
            return
        if n.type != "import_from_statement":
            return
        modn = self.f(n, "module_name")
        base = ""
        if modn is not None:
            if modn.type == "relative_import":
                txt = self.text(modn)
                level = len(txt) - len(txt.lstrip("."))
                rest = txt.lstrip(".")
                parts = self.pkg.split(".") if self.pkg else []
                if level > 1:
                    parts = parts[: len(parts) - (level - 1)]
                base = ".".join([p for p in parts if p] + ([rest] if rest else []))
            else:
                base = self.text(modn)
        for c in self.fs(n, "name"):
            if c.type == "aliased_import":
                nm = self.text(self.f(c, "name"))
                self.mod.imports[self.text(self.f(c, "alias"))] = f"{base}.{nm}" if base else nm
            elif c.type == "dotted_name":
                nm = self.text(c)
                self.mod.imports[nm] = f"{base}.{nm}" if base else nm

    def function(self, n, decs):
        name = self.text(self.f(n, "name"))
        qn = self.qual(name)
        self.scope.append(name)
        params = []
        for p in self.named(self.f(n, "parameters")):
            t = p.type
            if t == "identifier":
                params.append(ir.Param(self.text(p)))
            elif t in ("typed_parameter",):
                kids = self.named(p)
                nm = self.text(kids[0]) if kids else "?"
                ty = self.f(p, "type")
                params.append(ir.Param(nm.lstrip("*"), self.text(ty) if ty is not None else None))
            elif t in ("default_parameter", "typed_default_parameter"):
                ty = self.f(p, "type")
                params.append(ir.Param(self.text(self.f(p, "name")), self.text(ty) if ty is not None else None,
                                       self.expr(self.f(p, "value"))))
            elif t == "list_splat_pattern":
                params.append(ir.Param("*" + self.text(self.named(p)[0]) if self.named(p) else "*args"))
            elif t == "dictionary_splat_pattern":
                params.append(ir.Param("**" + self.text(self.named(p)[0]) if self.named(p) else "**kw"))
        body = self.block(self.f(n, "body"))
        self.scope.pop()
        cls = self.cls_stack[-1] if self.cls_stack and self.scope and \
            self.scope[-1] == self.cls_stack[-1].rsplit(".", 1)[-1] else None
        rt = self.f(n, "return_type")
        fn = ir.Function(name=name, qualname=qn, params=params, body=body, file=self.path, lang="python",
                         loc=self.loc(n), decorators=decs, cls=cls, return_type=self.text(rt) if rt is not None else None)
        self.mod.functions.append(fn)
        if cls:
            ci = self.mod.classes.get(cls)
            if ci is not None:
                ci.methods.setdefault(name, []).append(fn)
        return fn

    def classdef(self, n):
        name = self.text(self.f(n, "name"))
        qn = self.qual(name)
        bases = []
        sc = self.f(n, "superclasses")
        if sc is not None:
            for b in self.named(sc):
                if b.type in ("identifier", "attribute"):
                    bases.append(self.text(b))
        ci = ir.ClassInfo(name=name, qualname=qn, bases=bases, file=self.path, loc=self.loc(n))
        self.mod.classes[qn] = ci
        self.scope.append(name)
        self.cls_stack.append(qn)
        for s in self.named(self.f(n, "body")):
            if s.type == "function_definition":
                self.function(s, [])
            elif s.type == "decorated_definition":
                d = self.f(s, "definition")
                decs = [self.expr(self.named(x)[0]) for x in self.named(s) if x.type == "decorator" and self.named(x)]
                if d is not None and d.type == "function_definition":
                    self.function(d, decs)
                elif d is not None and d.type == "class_definition":
                    self.classdef(d)
            elif s.type == "class_definition":
                self.classdef(s)
            elif s.type == "expression_statement":
                kids = self.named(s)
                if kids and kids[0].type == "assignment":
                    left = self.f(kids[0], "left")
                    right = self.f(kids[0], "right")
                    if left is not None and left.type == "identifier" and right is not None:
                        ci.field_inits[self.text(left)] = self.expr(right)
            elif s.type in ("import_statement", "import_from_statement"):
                self.imports(s)
        self.cls_stack.pop()
        self.scope.pop()

    # ------------------------------------------------------------------ expressions
    def target(self, n):
        if n is None:
            return ir.Opaque([], "target")
        t = n.type
        L = self.loc(n)
        if t == "identifier":
            return ir.Name(self.text(n), L)
        if t == "attribute":
            return ir.Attr(self.expr(self.f(n, "object")), self.text(self.f(n, "attribute")), L)
        if t == "subscript":
            return self.subscript(n)
        if t in ("pattern_list", "tuple_pattern", "list_pattern", "tuple", "list", "expression_list"):
            return ir.ListLit([self.target(c) for c in self.named(n)], L)
        if t in ("list_splat_pattern", "parenthesized_expression"):
            kids = self.named(n)
            return self.target(kids[0]) if kids else ir.Opaque([], "target", L)
        return ir.Opaque([], "target", L)

    def subscript(self, n):
        L = self.loc(n)
        val = self.expr(self.f(n, "value"))
        subs = self.fs(n, "subscript")
        if len(subs) == 1 and subs[0].type == "slice":
            parts = [None, None, None]
            i = 0
            for c in subs[0].children:
                if not c.is_named and self.text(c) == ":":
                    i += 1
                elif c.is_named and i < 3:
                    parts[i] = self.expr(c)
            return ir.Index(val, None, L, slice=tuple(parts))
        if len(subs) == 1:
            return ir.Index(val, self.expr(subs[0]), L)
        return ir.Index(val, ir.ListLit([self.expr(s) for s in subs], L), L)

    def expr(self, n):
        if n is None:
            return None
        self.depth += 1
        try:
            if self.depth > 400:
                return ir.Opaque([], "deep", self.loc(n))
            return self._expr(n)
        finally:
            self.depth -= 1

    def string(self, n):
        L = self.loc(n)
        prefix = ""
        parts = []
        for c in n.children:
            t = c.type
            if t == "string_start":
                prefix = self.text(c).rstrip("'\"").lower()
            elif t == "string_content":
                txt = self.text(c)
                parts.append(ir.Const(txt if "r" in prefix else unescape(txt), L))
            elif t == "escape_sequence":
                parts.append(ir.Const(unescape(self.text(c)) if "r" not in prefix else self.text(c), L))
            elif t == "interpolation":
                e = self.f(c, "expression")
                parts.append(self.expr(e) if e is not None else ir.Const("", L))
        if "f" in prefix:
            return ir.Concat(parts, L)
        s = "".join(str(p.value) for p in parts if isinstance(p, ir.Const))
        return ir.Const(s.encode("latin-1", "replace") if "b" in prefix else s, L)

    def _expr(self, n):
        t = n.type
        L = self.loc(n)
        if t == "identifier":
            return ir.Name(self.text(n), L)
        if t == "string":
            return self.string(n)
        if t == "concatenated_string":
            parts = [self.string(c) for c in self.named(n)]
            if all(isinstance(p, ir.Const) for p in parts):
                return ir.Const("".join(str(p.value) for p in parts), L)
            return ir.Concat(parts, L)
        if t == "integer":
            try:
                return ir.Const(int(self.text(n).replace("_", "").rstrip("lLjJ"), 0), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "float":
            try:
                return ir.Const(float(self.text(n).replace("_", "").rstrip("jJ")), L)
            except ValueError:
                return ir.Const(None, L)
        if t in ("true", "false"):
            return ir.Const(t == "true", L)
        if t in ("none", "ellipsis"):
            return ir.Const(None, L)
        if t == "attribute":
            return ir.Attr(self.expr(self.f(n, "object")), self.text(self.f(n, "attribute")), L)
        if t == "subscript":
            return self.subscript(n)
        if t == "call":
            fn = self.expr(self.f(n, "function"))
            argn = self.f(n, "arguments")
            args, kwargs = [], {}
            star = False
            if argn is not None and argn.type == "generator_expression":
                args.append(self.expr(argn))
            elif argn is not None:
                for a in self.named(argn):
                    if a.type == "keyword_argument":
                        kwargs[self.text(self.f(a, "name"))] = self.expr(self.f(a, "value"))
                    elif a.type == "list_splat":
                        star = True
                        ks = self.named(a)
                        if ks:
                            args.append(self.expr(ks[0]))
                    elif a.type == "dictionary_splat":
                        ks = self.named(a)
                        if ks:
                            kwargs["**"] = self.expr(ks[0])
                    else:
                        args.append(self.expr(a))
            return ir.Call(fn, args, kwargs, L, star=star)
        if t == "binary_operator":
            return ir.BinOp(self.text(self.f(n, "operator")), self.expr(self.f(n, "left")),
                            self.expr(self.f(n, "right")), L)
        if t == "boolean_operator":
            op = self.text(self.f(n, "operator"))
            return ir.BoolOp(op, [self.expr(self.f(n, "left")), self.expr(self.f(n, "right"))], L)
        if t == "not_operator":
            return ir.Not(self.expr(self.f(n, "argument")), L)
        if t == "unary_operator":
            return ir.UnaryOp(self.text(self.f(n, "operator")), self.expr(self.f(n, "argument")), L)
        if t == "comparison_operator":
            operands = []
            ops = []
            pending = []
            for c in n.children:
                if c.is_named:
                    if pending:
                        ops.append(" ".join(pending))
                        pending = []
                    operands.append(self.expr(c))
                else:
                    pending.append(self.text(c))
            parts = []
            for i, op in enumerate(ops):
                if i + 1 < len(operands):
                    parts.append(ir.Compare(_CMP.get(op, "=="), operands[i], operands[i + 1], L))
            if not parts:
                return ir.Opaque(operands, "cmp", L)
            return parts[0] if len(parts) == 1 else ir.BoolOp("and", parts, L)
        if t == "conditional_expression":
            kids = self.named(n)
            if len(kids) == 3:
                return ir.Cond(self.expr(kids[1]), self.expr(kids[0]), self.expr(kids[2]), L)
            return self.opaque(n)
        if t in ("list", "tuple", "set", "expression_list"):
            return ir.ListLit([self.expr(c) for c in self.named(n)], L)
        if t == "dictionary":
            keys, vals = [], []
            for c in self.named(n):
                if c.type == "pair":
                    keys.append(self.expr(self.f(c, "key")))
                    vals.append(self.expr(self.f(c, "value")))
                elif c.type == "dictionary_splat":
                    ks = self.named(c)
                    keys.append(None)
                    vals.append(self.expr(ks[0]) if ks else ir.Const(None))
            return ir.DictLit(keys, vals, L)
        if t in ("list_comprehension", "set_comprehension", "generator_expression", "dictionary_comprehension"):
            kids = []
            for c in self.named(n):
                if c.type == "for_in_clause":
                    r = self.f(c, "right")
                    if r is not None:
                        kids.append(self.expr(r))
                elif c.type not in ("if_clause",):
                    kids.append(self.expr(c))
            return ir.Opaque(kids, "comprehension", L)
        if t == "lambda":
            params = []
            ps = self.f(n, "parameters")
            if ps is not None:
                for p in self.named(ps):
                    nm = self.f(p, "name")
                    params.append(ir.Param(self.text(nm if nm is not None else p)))
            fn = ir.Function(name="<lambda>", qualname=self.qual("<lambda>"), params=params,
                             body=[ir.Return(self.expr(self.f(n, "body")), L)], file=self.path, lang="python", loc=L)
            return ir.Lambda(fn, L)
        if t in ("parenthesized_expression", "await", "list_splat", "dictionary_splat", "named_expression"):
            kids = self.named(n)
            if t == "named_expression":
                v = self.f(n, "value")
                return self.expr(v) if v is not None else ir.Const(None, L)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "keyword_argument":
            return self.expr(self.f(n, "value"))
        return self.opaque(n)
