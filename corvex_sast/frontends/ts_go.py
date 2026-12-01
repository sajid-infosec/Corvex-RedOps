"""Go frontend (tree-sitter-go) -> IR."""
from __future__ import annotations

import os

from .. import ir
from .ts_base import TSLowerer, parse_tree, unescape

_CMP = {"==", "!=", "<", ">", "<=", ">="}
_NUM_TYPES = {"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "float32",
              "float64", "bool", "uintptr", "byte", "rune"}


def parse(source: str, relpath: str, lang: str = "go") -> ir.Module:
    tree, data = parse_tree(source, "go")
    return GoLowerer(relpath, source, data).lower(tree.root_node)


class GoLowerer(TSLowerer):
    lang = "go"

    def __init__(self, *a):
        super().__init__(*a)
        self.pkg = ""
        self.anon = 0

    def lower(self, root) -> ir.Module:
        m = self.mod
        self.collect_comments(root)
        d = os.path.dirname(self.path) or "."
        for c in self.named(root):
            if c.type == "package_clause":
                for k in self.named(c):
                    self.pkg = self.text(k)
            elif c.type == "import_declaration":
                for spec in self._import_specs(c):
                    path = self.text(self.f(spec, "path")).strip('"`')
                    nm = self.f(spec, "name")
                    alias = self.text(nm) if nm is not None else path.rstrip("/").rsplit("/", 1)[-1]
                    if alias.startswith("v") and alias[1:].isdigit() and "/" in path:   # .../v2
                        alias = path.rstrip("/").rsplit("/", 2)[-2]
                    if alias in ("_", "."):
                        continue
                    m.imports[alias] = path
        m.package = f"{d}:{self.pkg}"
        m.name = m.package
        body = []
        for c in self.named(root):
            t = c.type
            if t == "function_declaration":
                fn = self.function(c, self.text(self.f(c, "name")))
                body.append(ir.Assign([ir.Name(fn.name)], ir.Lambda(fn, fn.loc), fn.loc))
            elif t == "method_declaration":
                self.method(c)
            elif t == "type_declaration":
                self.type_decl(c)
            elif t in ("var_declaration", "const_declaration"):
                r = self.stmt(c)
                if r:
                    body.extend(r if isinstance(r, list) else [r])
        m.toplevel = ir.Function(name="<module>", qualname=f"{m.name}.<module>", params=[], body=body,
                                 file=self.path, lang="go", loc=ir.Loc(1))
        return m

    def _import_specs(self, n):
        out = []
        for k in self.named(n):
            if k.type == "import_spec":
                out.append(k)
            elif k.type == "import_spec_list":
                out.extend(x for x in self.named(k) if x.type == "import_spec")
        return out

    # ------------------------------------------------------------------ types / funcs
    def gotype(self, n):
        if n is None:
            return None
        t = n.type
        if t == "pointer_type":
            kids = self.named(n)
            return self.gotype(kids[0]) if kids else None
        if t == "qualified_type":
            pkg = self.text(self.f(n, "package"))
            name = self.text(self.f(n, "name"))
            return f"{self.mod.imports.get(pkg, pkg)}.{name}"
        if t == "type_identifier":
            nm = self.text(n)
            if nm in _NUM_TYPES or nm in ("string", "error", "any"):
                return nm
            return f"{self.mod.package}.{nm}"
        if t == "generic_type":
            kids = self.named(n)
            return self.gotype(kids[0]) if kids else None
        if t in ("slice_type", "array_type"):
            el = self.f(n, "element")
            inner = self.gotype(el)
            return (inner or "?") + "[]"
        if t == "map_type":
            return "map"
        return self.text(n)

    def params(self, pl):
        out = []
        for p in self.named(pl):
            if p.type in ("parameter_declaration", "variadic_parameter_declaration"):
                typ = self.gotype(self.f(p, "type"))
                names = self.fs(p, "name")
                if not names:
                    out.append(ir.Param(f"$p{len(out)}", typ))
                for nm in names:
                    pname = self.text(nm)
                    out.append(ir.Param(("*" + pname) if p.type.startswith("variadic") else pname, typ))
        return out

    def function(self, n, name, cls=None, recv=None):
        params = ([recv] if recv else []) + self.params(self.f(n, "parameters"))
        body = self.block(self.f(n, "body"))
        res = self.f(n, "result")
        fn = ir.Function(name=name, qualname=f"{cls or self.mod.package}.{name}", params=params, body=body,
                         file=self.path, lang="go", loc=self.loc(n), cls=cls,
                         return_type=self.gotype(res) if res is not None and res.type != "parameter_list" else None)
        self.mod.functions.append(fn)
        return fn

    def method(self, n):
        recvl = self.named(self.f(n, "receiver"))
        recv = None
        cls = None
        if recvl:
            p = recvl[0]
            cls = self.gotype(self.f(p, "type"))
            nm = self.f(p, "name")
            recv = ir.Param(self.text(nm) if nm is not None else "$recv", cls)
        name = self.text(self.f(n, "name"))
        fn = self.function(n, name, cls=cls, recv=recv)
        fn.meta["go_receiver"] = True
        ci = self.mod.classes.get(cls)
        if ci is None and cls:
            ci = ir.ClassInfo(name=cls.rsplit(".", 1)[-1], qualname=cls, file=self.path)
            self.mod.classes[cls] = ci
        if ci is not None:
            ci.methods.setdefault(name, []).append(fn)
        return fn

    def type_decl(self, n):
        for spec in self.named(n):
            if spec.type not in ("type_spec", "type_alias"):
                continue
            name = self.text(self.f(spec, "name"))
            q = f"{self.mod.package}.{name}"
            ci = self.mod.classes.get(q) or ir.ClassInfo(name=name, qualname=q, file=self.path, loc=self.loc(spec))
            ty = self.f(spec, "type")
            if ty is not None and ty.type == "struct_type":
                for fl in self.named(ty):
                    for fd in self.named(fl):
                        if fd.type == "field_declaration":
                            ft = self.gotype(self.f(fd, "type"))
                            names = self.fs(fd, "name")
                            if not names and ft:
                                ci.bases.append(ft)
                            for nm in names:
                                ci.fields[self.text(nm)] = ft
            elif ty is not None and ty.type == "interface_type":
                ci.meta = {"interface": True} if hasattr(ci, "meta") else None
            self.mod.classes[q] = ci

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type == "block":
            out = []
            for c in self.named(n):
                if c.type == "statement_list":
                    for s in self.named(c):
                        r = self.stmt(s)
                        if r is not None:
                            out.extend(r if isinstance(r, list) else [r])
                else:
                    r = self.stmt(c)
                    if r is not None:
                        out.extend(r if isinstance(r, list) else [r])
            return out
        r = self.stmt(n)
        return [] if r is None else (r if isinstance(r, list) else [r])

    def stmt_list(self, n):
        out = []
        for c in self.named(n):
            if c.type == "statement_list":
                out.extend(self.stmt_list(c))
                continue
            r = self.stmt(c)
            if r is not None:
                out.extend(r if isinstance(r, list) else [r])
        return out

    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t in ("short_var_declaration", "assignment_statement"):
            left = [self.lval(x) for x in self.named(self.f(n, "left"))]
            right = [self.expr(x) for x in self.named(self.f(n, "right"))]
            op = self.text(self.f(n, "operator")) if t == "assignment_statement" else ":="
            return self._assign(left, right, L, op)
        if t in ("var_declaration", "const_declaration"):
            out = []
            for spec in self.named(n):
                if spec.type not in ("var_spec", "const_spec", "var_spec_list"):
                    continue
                specs = self.named(spec) if spec.type == "var_spec_list" else [spec]
                for sp in specs:
                    names = [ir.Name(self.text(x), L) for x in self.fs(sp, "name")]
                    ty = self.gotype(self.f(sp, "type"))
                    v = self.f(sp, "value")
                    vals = [self.expr(x) for x in self.named(v)] if v is not None else []
                    if not vals:
                        for nm in names:
                            out.append(ir.Assign([nm], ir.Const(None, L), L, decl_type=ty))
                    else:
                        out.extend(self._assign(names, vals, L, "="))
            return out
        if t == "expression_statement":
            kids = self.named(n)
            return ir.ExprStmt(self.expr(kids[0]), L) if kids else None
        if t in ("inc_statement", "dec_statement"):
            kids = self.named(n)
            return ir.Assign([self.lval(kids[0])], ir.Const(1, L), L, aug_op="+") if kids else None
        if t == "if_statement":
            pre = []
            init = self.f(n, "initializer")
            if init is not None:
                r = self.stmt(init)
                if r is not None:
                    pre = r if isinstance(r, list) else [r]
            alt = self.f(n, "alternative")
            return pre + [ir.If(self.expr(self.f(n, "condition")), self.block(self.f(n, "consequence")),
                                self.block(alt) if alt is not None else [], L)]
        if t == "for_statement":
            body = self.block(self.f(n, "body"))
            for c in self.named(n):
                if c.type == "for_clause":
                    init = self.stmt(self.f(c, "initializer")) if self.f(c, "initializer") is not None else []
                    upd = self.stmt(self.f(c, "update")) if self.f(c, "update") is not None else []
                    cond = self.f(c, "condition")
                    return ir.Loop(body, test=self.expr(cond) if cond is not None else None, loc=L,
                                   init=init if isinstance(init, list) else [init],
                                   update=upd if isinstance(upd, list) else [upd])
                if c.type == "range_clause":
                    left = [self.lval(x) for x in self.named(self.f(c, "left"))] if self.f(c, "left") is not None else []
                    it = self.expr(self.f(c, "right"))
                    tgt = None
                    pre = []
                    if len(left) == 2:
                        tgt = left[1]
                        pre = [ir.Assign([left[0]], ir.Opaque([it], "key", L), L)]
                    elif left:
                        tgt = left[0]
                        pre = []
                        return ir.Loop(body, target=ir.Name("$_"), iter=it, loc=L) if False else \
                            ir.Loop([ir.Assign([left[0]], ir.Opaque([it], "key", L), L)] + body, iter=it,
                                    target=ir.Name("$elem"), loc=L)
                    return ir.Loop(pre + body, target=tgt, iter=it, loc=L)
                if c.type not in ("block",):
                    return ir.Loop(body, test=self.expr(c), loc=L)
            return ir.Loop(body, loc=L)
        if t in ("expression_switch_statement", "type_switch_statement", "select_statement"):
            pre = []
            init = self.f(n, "initializer")
            if init is not None:
                r = self.stmt(init)
                if r is not None:
                    pre = r if isinstance(r, list) else [r]
            v = self.f(n, "value")
            subj = self.expr(v) if v is not None and t == "expression_switch_statement" else ir.Opaque([], "sw", L)
            cases = []
            for c in self.named(n):
                if c.type in ("expression_case", "type_case", "communication_case"):
                    vals = self.f(c, "value")
                    pats = [self.expr(x) for x in self.named(vals)] if vals is not None and \
                        c.type == "expression_case" else [ir.Opaque([], "case", L)]
                    cases.append((pats, None, self.stmt_list(c)))
                elif c.type == "default_case":
                    cases.append((None, None, self.stmt_list(c)))
            return pre + [ir.Switch(subj, cases, L, fallthrough=False)]
        if t == "return_statement":
            kids = self.named(n)
            if not kids:
                return ir.Return(None, L)
            vals = [self.expr(x) for x in self.named(kids[0])] if kids[0].type == "expression_list" else \
                [self.expr(kids[0])]
            return ir.Return(vals[0] if len(vals) == 1 else ir.ListLit(vals, L), L)
        if t in ("defer_statement", "go_statement"):
            kids = self.named(n)
            return ir.ExprStmt(self.expr(kids[0]), L) if kids else None
        if t == "block":
            return self.block(n)
        if t == "labeled_statement":
            kids = self.named(n)
            return self.stmt(kids[-1]) if len(kids) > 1 else None
        if t == "break_statement":
            return ir.Break(L)
        if t == "continue_statement":
            return ir.Continue(L)
        if t == "send_statement":
            return None
        if t == "type_declaration":
            self.type_decl(n)
            return None
        if t.endswith("_expression"):
            return ir.ExprStmt(self.expr(n), L)
        return None

    def _assign(self, left, right, L, op):
        if op not in ("=", ":="):
            return [ir.Assign([left[0]], right[0], L, aug_op=op.rstrip("="))] if left and right else []
        if len(left) == len(right):
            return [ir.Assign([lv], rv, L) for lv, rv in zip(left, right)]
        if len(right) == 1:
            return [ir.Assign([ir.ListLit(left, L)], right[0], L)]
        return [ir.Assign([lv], ir.Opaque(right, "multi", L), L) for lv in left]

    def lval(self, n):
        t = n.type
        L = self.loc(n)
        if t == "identifier":
            return ir.Name(self.text(n), L)
        if t == "selector_expression":
            return ir.Attr(self.expr(self.f(n, "operand")), self.text(self.f(n, "field")), L)
        if t == "index_expression":
            return ir.Index(self.expr(self.f(n, "operand")), self.expr(self.f(n, "index")), L)
        if t == "unary_expression":
            return self.lval(self.f(n, "operand"))
        if t == "parenthesized_expression":
            kids = self.named(n)
            return self.lval(kids[0]) if kids else ir.Opaque([], "lval", L)
        return ir.Opaque([], "lval", L)

    # ------------------------------------------------------------------ expressions
    def expr(self, n):
        if n is None:
            return ir.Const(None)
        self.depth += 1
        try:
            if self.depth > 400:
                return ir.Opaque([], "deep", self.loc(n))
            return self._expr(n)
        finally:
            self.depth -= 1

    def _expr(self, n):
        t = n.type
        L = self.loc(n)
        if t in ("identifier", "field_identifier", "package_identifier"):
            nm = self.text(n)
            return ir.Name(nm, L)
        if t == "interpreted_string_literal":
            return ir.Const(unescape(self.text(n)[1:-1]), L)
        if t == "raw_string_literal":
            return ir.Const(self.text(n)[1:-1], L)
        if t == "rune_literal":
            return ir.Const(unescape(self.text(n)[1:-1]), L)
        if t == "int_literal":
            try:
                return ir.Const(int(self.text(n).replace("_", ""), 0), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "float_literal":
            try:
                return ir.Const(float(self.text(n).replace("_", "")), L)
            except ValueError:
                return ir.Const(None, L)
        if t in ("true", "false"):
            return ir.Const(t == "true", L)
        if t in ("nil", "iota"):
            return ir.Const(None, L)
        if t == "selector_expression":
            return ir.Attr(self.expr(self.f(n, "operand")), self.text(self.f(n, "field")), L)
        if t == "call_expression":
            fn = self.f(n, "function")
            args = self.args(self.f(n, "arguments"))
            if fn is not None and fn.type in ("slice_type", "array_type", "qualified_type", "map_type") or \
                    (fn is not None and fn.type == "identifier" and self.text(fn) in _NUM_TYPES | {"string"}):
                tn = self.text(fn)
                if tn in _NUM_TYPES:
                    return ir.Call(ir.Name("$numconv", L), args, {}, L)
                if fn.type == "qualified_type":
                    return ir.Call(ir.Name(self.text(self.f(fn, "package")), L) if False else
                                   ir.Attr(ir.Name(self.text(self.f(fn, "package")), L),
                                           self.text(self.f(fn, "name")), L), args, {}, L)
                return args[0] if args else ir.Const(None, L)
            return ir.Call(self.expr(fn), args, {}, L)
        if t == "type_conversion_expression":
            ty = self.f(n, "type")
            op = self.f(n, "operand")
            if ty is not None and self.text(ty) in _NUM_TYPES:
                return ir.Call(ir.Name("$numconv", L), [self.expr(op)], {}, L)
            if ty is not None and ty.type == "qualified_type":
                return ir.Call(ir.Attr(ir.Name(self.text(self.f(ty, "package")), L), self.text(self.f(ty, "name")), L),
                               [self.expr(op)], {}, L)
            return self.expr(op)
        if t == "index_expression":
            return ir.Index(self.expr(self.f(n, "operand")), self.expr(self.f(n, "index")), L)
        if t == "slice_expression":
            lo = self.f(n, "start")
            hi = self.f(n, "end")
            return ir.Index(self.expr(self.f(n, "operand")), None, L,
                            slice=(self.expr(lo) if lo is not None else None,
                                   self.expr(hi) if hi is not None else None, None))
        if t == "binary_expression":
            op = self.text(self.f(n, "operator"))
            left = self.expr(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op in ("&&", "||"):
                return ir.BoolOp("and" if op == "&&" else "or", [left, right], L)
            if op in _CMP:
                return ir.Compare(op, left, right, L)
            return ir.BinOp(op, left, right, L)
        if t == "unary_expression":
            op = self.text(self.f(n, "operator"))
            operand = self.expr(self.f(n, "operand"))
            if op == "!":
                return ir.Not(operand, L)
            if op in ("&", "*", "<-"):
                return operand
            return ir.UnaryOp(op, operand, L)
        if t in ("parenthesized_expression", "type_assertion_expression"):
            kids = self.named(n)
            op = self.f(n, "operand")
            return self.expr(op if op is not None else (kids[0] if kids else None))
        if t == "composite_literal":
            return self.composite(n)
        if t == "func_literal":
            self.anon += 1
            fn = ir.Function(name=f"<func{self.anon}>", qualname=f"{self.mod.package}.<func{self.anon}>",
                             params=self.params(self.f(n, "parameters")), body=self.block(self.f(n, "body")),
                             file=self.path, lang="go", loc=L)
            self.mod.functions.append(fn)
            return ir.Lambda(fn, L)
        if t == "variadic_argument":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "expression_list":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        return self.opaque(n)

    def composite(self, n):
        L = self.loc(n)
        ty = self.f(n, "type")
        body = self.f(n, "body")
        elems = self.named(body) if body is not None else []
        tname = self.gotype(ty) if ty is not None else None
        if ty is not None and ty.type in ("slice_type", "array_type", "implicit_length_array_type"):
            vals = []
            for e in elems:
                ks = self.named(e)
                vals.append(self.expr(ks[-1] if e.type in ("literal_element", "keyed_element") and ks else e))
            return ir.ListLit(vals, L)
        keyed = [e for e in elems if e.type == "keyed_element"]
        if ty is not None and ty.type == "map_type":
            keys, vals = [], []
            for e in keyed:
                ks = self.named(e)
                if len(ks) == 2:
                    keys.append(self._lit(ks[0]))
                    vals.append(self._lit(ks[1]))
            return ir.DictLit(keys, vals, L)
        kw = {}
        args = []
        for e in elems:
            ks = self.named(e)
            if e.type == "keyed_element" and len(ks) == 2:
                kw[self.text(ks[0]).strip()] = self._lit(ks[1])
            elif ks:
                args.append(self._lit(ks[-1]) if e.type == "literal_element" else self.expr(e))
        return ir.Call(ir.Name((tname or "struct").rsplit(".", 1)[-1], L), args, kw, L, new=True, type_name=tname)

    def _lit(self, e):
        if e.type == "literal_element":
            ks = self.named(e)
            return self.expr(ks[0]) if ks else ir.Const(None)
        return self.expr(e)

    def args(self, n):
        if n is None:
            return []
        return [self.expr(c) for c in self.named(n) if not c.type.endswith("_type") or c.type == "type_identifier"]
