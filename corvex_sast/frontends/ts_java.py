"""Java frontend (tree-sitter-java) -> IR."""
from __future__ import annotations

import re

from .. import ir
from .ts_base import TSLowerer, parse_tree, strip_generics, unescape

_BIN_OPS = {"+", "-", "*", "/", "%", "<<", ">>", ">>>", "&", "|", "^"}
_CMP_OPS = {"==", "!=", "<", ">", "<=", ">="}


def parse(source: str, relpath: str, lang: str = "java") -> ir.Module:
    tree, data = parse_tree(source, "java")
    lw = JavaLowerer(relpath, source, data)
    return lw.lower(tree.root_node)


class JavaLowerer(TSLowerer):
    lang = "java"

    def __init__(self, *a):
        super().__init__(*a)
        self.cls_stack = []
        self.anon = 0

    # ------------------------------------------------------------------ module
    def lower(self, root) -> ir.Module:
        m = self.mod
        self.collect_comments(root)
        for c in self.named(root):
            if c.type == "package_declaration":
                for k in self.named(c):
                    if k.type in ("scoped_identifier", "identifier"):
                        m.package = self.text(k)
            elif c.type == "import_declaration":
                name = ""
                star = False
                for k in self.named(c):
                    if k.type in ("scoped_identifier", "identifier"):
                        name = self.text(k)
                    elif k.type == "asterisk":
                        star = True
                if name and not star:
                    m.imports[name.rsplit(".", 1)[-1]] = name
        m.name = m.package
        for c in self.named(root):
            if c.type in ("class_declaration", "interface_declaration", "enum_declaration",
                          "record_declaration", "annotation_type_declaration"):
                self.class_decl(c, m.package)
        m.toplevel = ir.Function(name="<module>", qualname=f"{m.package}.<module>", params=[], body=[],
                                 file=self.path, lang="java")
        return m

    def class_decl(self, n, outer: str):
        name = self.text(self.f(n, "name")) or f"Anon{self.anon}"
        qn = f"{outer}.{name}" if outer else name
        bases = []
        sc = self.f(n, "superclass")
        if sc is not None:
            for k in self.named(sc):
                bases.append(strip_generics(self.text(k)))
        itf = self.f(n, "interfaces")
        if itf is not None:
            for tl in self.named(itf):
                for k in self.named(tl):
                    bases.append(strip_generics(self.text(k)))
        if n.type == "interface_declaration":
            ext = [c for c in self.named(n) if c.type == "extends_interfaces"]
            for e in ext:
                for tl in self.named(e):
                    for k in self.named(tl):
                        bases.append(strip_generics(self.text(k)))
        ci = ir.ClassInfo(name=name, qualname=qn, bases=bases, file=self.path, loc=self.loc(n),
                          annotations=self.annotations(n))
        self.mod.classes[qn] = ci
        self.cls_stack.append(qn)
        body = self.f(n, "body")
        for c in self.named(body):
            t = c.type
            if t == "field_declaration" or t == "constant_declaration":
                typ = self.type_text(self.f(c, "type"))
                for d in self.fs(c, "declarator"):
                    fname = self.text(self.f(d, "name"))
                    ci.fields[fname] = typ
                    v = self.f(d, "value")
                    if v is not None:
                        ci.field_inits[fname] = self.expr(v)
            elif t in ("method_declaration", "constructor_declaration", "compact_constructor_declaration"):
                fn = self.method(c, qn, ci)
                ci.methods.setdefault(fn.name, []).append(fn)
            elif t in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
                self.class_decl(c, qn)
            elif t in ("static_initializer", "block"):
                pass
            elif t == "enum_body_declarations":
                for k in self.named(c):
                    if k.type == "method_declaration":
                        fn = self.method(k, qn, ci)
                        ci.methods.setdefault(fn.name, []).append(fn)
        self.cls_stack.pop()
        return ci

    def annotations(self, n):
        out = []
        for c in n.children:
            if c.type == "modifiers":
                for a in c.named_children:
                    if a.type in ("annotation", "marker_annotation"):
                        nm = self.text(self.f(a, "name"))
                        args = self.f(a, "arguments")
                        out.append((nm.rsplit(".", 1)[-1], self.text(args) if args is not None else ""))
        return out

    def modifiers(self, n):
        for c in n.children:
            if c.type == "modifiers":
                return self.text(c)
        return ""

    def method(self, n, cls_q, ci) -> ir.Function:
        name = self.text(self.f(n, "name"))
        if n.type != "method_declaration":
            name = name or cls_q.rsplit(".", 1)[-1]
        params = []
        ps = self.f(n, "parameters")
        for p in self.named(ps):
            if p.type == "formal_parameter":
                params.append(ir.Param(self.text(self.f(p, "name")), self.type_text(self.f(p, "type")),
                                       annotations=self.annotations(p)))
            elif p.type == "spread_parameter":
                tn = ""
                pname = ""
                for k in self.named(p):
                    if k.type == "variable_declarator":
                        pname = self.text(self.f(k, "name"))
                    elif "type" in k.type:
                        tn = self.text(k)
                params.append(ir.Param(pname, tn + "..."))
        body = self.f(n, "body")
        stmts = self.block(body) if body is not None else []
        mods = self.modifiers(n)
        fn = ir.Function(name=name, qualname=f"{cls_q}.{name}", params=params, body=stmts, file=self.path,
                         lang="java", loc=self.loc(n), decorators=self.annotations(n), cls=cls_q,
                         is_static="static" in mods,
                         return_type=self.type_text(self.f(n, "type")) if n.type == "method_declaration" else None)
        if body is None:
            fn.meta["abstract"] = True
        self.mod.functions.append(fn)
        return fn

    def type_text(self, n):
        if n is None:
            return None
        t = self.text(n)
        t = re.sub(r"\s+", "", t)
        return t

    # ------------------------------------------------------------------ statements
    def block(self, n) -> list:
        if n is None:
            return []
        if n.type == "block":
            out = []
            for c in self.named(n):
                r = self.stmt(c)
                if r is None:
                    continue
                if isinstance(r, list):
                    out.extend(r)
                else:
                    out.append(r)
            return out
        r = self.stmt(n)
        if r is None:
            return []
        return r if isinstance(r, list) else [r]

    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t == "block":
            return self.block(n)
        if t == "local_variable_declaration":
            typ = self.type_text(self.f(n, "type"))
            out = []
            for d in self.fs(n, "declarator"):
                v = self.f(d, "value")
                nm = ir.Name(self.text(self.f(d, "name")), self.loc(d))
                if v is None:
                    out.append(ir.Assign([nm], ir.Const(None, L), L, decl_type=typ))
                else:
                    out.append(ir.Assign([nm], self.expr(v), L, decl_type=typ if typ != "var" else None))
            return out
        if t == "expression_statement":
            for c in self.named(n):
                return self.expr_stmt(c)
            return None
        if t == "if_statement":
            return ir.If(self.cond(self.f(n, "condition")), self.block(self.f(n, "consequence")),
                         self.block(self.f(n, "alternative")), L)
        if t == "while_statement":
            return ir.Loop(self.block(self.f(n, "body")), test=self.cond(self.f(n, "condition")), loc=L)
        if t == "do_statement":
            body = self.block(self.f(n, "body"))
            return body + [ir.Loop(body, test=self.cond(self.f(n, "condition")), loc=L)]
        if t == "for_statement":
            init = []
            for i in self.fs(n, "init"):
                r = self.stmt(i) if i.type == "local_variable_declaration" else self.expr_stmt(i)
                if r is not None:
                    init.extend(r if isinstance(r, list) else [r])
            upd = []
            for u in self.fs(n, "update"):
                r = self.expr_stmt(u)
                if r is not None:
                    upd.extend(r if isinstance(r, list) else [r])
            c = self.f(n, "condition")
            return ir.Loop(self.block(self.f(n, "body")), test=self.expr(c) if c is not None else None, loc=L,
                           init=init, update=upd)
        if t == "enhanced_for_statement":
            tgt = ir.Name(self.text(self.f(n, "name")), L)
            return ir.Loop(self.block(self.f(n, "body")), target=tgt, iter=self.expr(self.f(n, "value")), loc=L)
        if t == "return_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
        if t == "throw_statement":
            kids = self.named(n)
            return ir.Raise(self.expr(kids[0]) if kids else None, L)
        if t == "break_statement":
            return ir.Break(L)
        if t == "continue_statement":
            return ir.Continue(L)
        if t == "yield_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
        if t in ("try_statement", "try_with_resources_statement"):
            res = []
            rs = self.f(n, "resources")
            if rs is not None:
                for r in self.named(rs):
                    if r.type == "resource":
                        v = self.f(r, "value")
                        nm = self.f(r, "name")
                        if v is not None and nm is not None:
                            res.append(ir.Assign([ir.Name(self.text(nm))], self.expr(v), self.loc(r),
                                                 decl_type=self.type_text(self.f(r, "type"))))
                        elif v is None:
                            res.append(ir.ExprStmt(self.expr(self.named(r)[0]), self.loc(r)))
            handlers = []
            final = []
            for c in self.named(n):
                if c.type == "catch_clause":
                    pname = None
                    for k in self.named(c):
                        if k.type == "catch_formal_parameter":
                            pname = self.text(self.f(k, "name"))
                    handlers.append((pname, self.block(self.f(c, "body"))))
                elif c.type == "finally_clause":
                    for k in self.named(c):
                        if k.type == "block":
                            final = self.block(k)
            return ir.Try(self.block(self.f(n, "body")), handlers, [], final, L, resources=res)
        if t in ("switch_expression", "switch_statement"):
            return self.switch(n)
        if t == "labeled_statement":
            kids = self.named(n)
            return self.stmt(kids[-1]) if kids else None
        if t == "synchronized_statement":
            return self.block(self.f(n, "body"))
        if t in ("class_declaration", "local_class_declaration", "interface_declaration", "enum_declaration",
                 "record_declaration"):
            cq = self.cls_stack[-1] if self.cls_stack else self.mod.package
            self.class_decl(n, cq)
            return None
        if t == "assert_statement":
            return None
        if t in ("explicit_constructor_invocation",):
            return ir.ExprStmt(self.opaque(n), L)
        if t.endswith("_expression") or t in ("method_invocation", "object_creation_expression"):
            return self.expr_stmt(n)
        return None

    def expr_stmt(self, n):
        L = self.loc(n)
        t = n.type
        if t == "assignment_expression":
            op = self.text(self.f(n, "operator"))
            left = self.lval(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op == "=":
                return ir.Assign([left], right, L)
            return ir.Assign([left], right, L, aug_op=op[:-1])
        if t == "update_expression":
            kids = self.named(n)
            if kids:
                return ir.Assign([self.lval(kids[0])], ir.Const(1, L), L, aug_op="+")
            return None
        if t in ("switch_expression",):
            return self.switch(n)
        return ir.ExprStmt(self.expr(n), L)

    def switch(self, n):
        subj = self.cond(self.f(n, "condition"))
        body = self.f(n, "body")
        cases = []
        rules = False
        for g in self.named(body):
            if g.type == "switch_block_statement_group":
                pats = []
                is_default = False
                stmts = []
                for k in self.named(g):
                    if k.type == "switch_label":
                        ks = self.named(k)
                        if not ks:
                            is_default = True
                        for e in ks:
                            if e.type in ("guard",):
                                continue
                            pats.append(self.expr(e))
                    else:
                        r = self.stmt(k)
                        if r is not None:
                            stmts.extend(r if isinstance(r, list) else [r])
                cases.append((None if is_default or not pats else pats, None, stmts))
            elif g.type == "switch_rule":
                rules = True
                pats = []
                is_default = False
                stmts = []
                for k in self.named(g):
                    if k.type == "switch_label":
                        ks = self.named(k)
                        if not ks:
                            is_default = True
                        for e in ks:
                            pats.append(self.expr(e))
                    elif k.type == "block":
                        stmts = self.block(k)
                    elif k.type == "throw_statement":
                        stmts = [self.stmt(k)]
                    else:
                        if k.type == "expression_statement":
                            stmts = [self.stmt(k)]
                        else:
                            stmts = [ir.Return(self.expr(k), self.loc(k))]
                cases.append((None if is_default or not pats else pats, None, [s for s in stmts if s]))
        return ir.Switch(subj, cases, self.loc(n), fallthrough=not rules)

    def cond(self, n):
        if n is None:
            return ir.Const(True)
        if n.type == "parenthesized_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(True)
        return self.expr(n)

    def lval(self, n):
        t = n.type
        if t == "identifier":
            return ir.Name(self.text(n), self.loc(n))
        if t == "field_access":
            obj = self.f(n, "object")
            fld = self.text(self.f(n, "field"))
            if obj is not None and obj.type == "this":
                return ir.Name(fld, self.loc(n))
            return ir.Attr(self.expr(obj), fld, self.loc(n))
        if t == "array_access":
            return ir.Index(self.expr(self.f(n, "array")), self.expr(self.f(n, "index")), self.loc(n))
        if t == "parenthesized_expression":
            return self.lval(self.named(n)[0])
        return ir.Opaque([], "lval", self.loc(n))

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
        if t == "identifier":
            return ir.Name(self.text(n), L)
        if t in ("string_literal", "text_block"):
            raw = self.text(n)
            if raw.startswith('"""'):
                return ir.Const(unescape(raw[3:-3]), L)
            return ir.Const(unescape(raw[1:-1]), L)
        if t == "character_literal":
            return ir.Const(unescape(self.text(n)[1:-1]), L)
        if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
                 "binary_integer_literal"):
            s = self.text(n).rstrip("lL").replace("_", "")
            try:
                return ir.Const(int(s, 0) if not (s.startswith("0") and len(s) > 1 and s[1].isdigit()) else int(s, 8), L)
            except ValueError:
                return ir.Const(None, L)
        if t in ("decimal_floating_point_literal", "hex_floating_point_literal"):
            try:
                return ir.Const(float(self.text(n).rstrip("fFdD").replace("_", "")), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "true":
            return ir.Const(True, L)
        if t == "false":
            return ir.Const(False, L)
        if t == "null_literal":
            return ir.Const(None, L)
        if t == "this":
            return ir.Name("this", L)
        if t == "parenthesized_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "method_invocation":
            obj = self.f(n, "object")
            name = self.text(self.f(n, "name"))
            args = self.args(self.f(n, "arguments"))
            if obj is None:
                return ir.Call(ir.Name(name, L), args, {}, L)
            if obj.type == "this":
                return ir.Call(ir.Name(name, L), args, {}, L)
            if obj.type == "super":
                return ir.Call(ir.Attr(ir.Name("super", L), name, L), args, {}, L)
            return ir.Call(ir.Attr(self.expr(obj), name, L), args, {}, L)
        if t == "object_creation_expression":
            tn = strip_generics(self.type_text(self.f(n, "type")) or "")
            args = self.args(self.f(n, "arguments"))
            body = [c for c in self.named(n) if c.type == "class_body"]
            if body:
                # anonymous class: lower its methods as a class extending the type
                self.anon += 1
                cq = (self.cls_stack[-1] if self.cls_stack else self.mod.package) + f".$Anon{self.anon}"
                ci = ir.ClassInfo(name=f"$Anon{self.anon}", qualname=cq, bases=[tn], file=self.path, loc=L)
                self.mod.classes[cq] = ci
                self.cls_stack.append(cq)
                for c in self.named(body[0]):
                    if c.type == "method_declaration":
                        fn = self.method(c, cq, ci)
                        ci.methods.setdefault(fn.name, []).append(fn)
                self.cls_stack.pop()
                return ir.Call(ir.Name(f"$Anon{self.anon}", L), args, {}, L, new=True, type_name=cq)
            return ir.Call(ir.Name(tn.rsplit(".", 1)[-1], L), args, {}, L, new=True, type_name=tn)
        if t == "field_access":
            obj = self.f(n, "object")
            fld = self.text(self.f(n, "field"))
            if obj is not None and obj.type == "this":
                return ir.Name(fld, L)
            return ir.Attr(self.expr(obj), fld, L)
        if t == "scoped_identifier":
            return self.scoped(n)
        if t == "array_access":
            return ir.Index(self.expr(self.f(n, "array")), self.expr(self.f(n, "index")), L)
        if t == "binary_expression":
            op = self.text(self.f(n, "operator"))
            left = self.expr(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op in ("&&", "||"):
                return ir.BoolOp("and" if op == "&&" else "or", [left, right], L)
            if op in _CMP_OPS:
                return ir.Compare(op, left, right, L)
            return ir.BinOp(op, left, right, L)
        if t == "unary_expression":
            op = self.text(self.f(n, "operator"))
            operand = self.expr(self.f(n, "operand"))
            if op == "!":
                return ir.Not(operand, L)
            return ir.UnaryOp(op, operand, L)
        if t == "update_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "ternary_expression":
            return ir.Cond(self.expr(self.f(n, "condition")), self.expr(self.f(n, "consequence")),
                           self.expr(self.f(n, "alternative")), L)
        if t == "cast_expression":
            return self.expr(self.f(n, "value"))
        if t == "assignment_expression":
            # value of an assignment expression: the right-hand side
            return self.expr(self.f(n, "right"))
        if t == "array_initializer":
            return ir.ListLit([self.expr(c) for c in self.named(n)], L)
        if t == "array_creation_expression":
            v = self.f(n, "value")
            if v is not None:
                return self.expr(v)
            return ir.Call(ir.Name("$newarray", L), [], {}, L, new=True, type_name=self.type_text(
                self.f(n, "type")) + "[]")
        if t == "lambda_expression":
            params = []
            ps = self.f(n, "parameters")
            if ps is not None:
                if ps.type == "identifier":
                    params.append(ir.Param(self.text(ps)))
                else:
                    for p in self.named(ps):
                        nm = self.f(p, "name") if p.type == "formal_parameter" else p
                        params.append(ir.Param(self.text(nm)))
            body = self.f(n, "body")
            stmts = self.block(body) if body is not None and body.type == "block" else \
                [ir.Return(self.expr(body), L)]
            fn = ir.Function(name="<lambda>", qualname=f"{self.cls_stack[-1] if self.cls_stack else ''}.<lambda>",
                             params=params, body=stmts, file=self.path, lang="java", loc=L,
                             cls=self.cls_stack[-1] if self.cls_stack else None)
            return ir.Lambda(fn, L)
        if t == "instanceof_expression":
            return ir.Opaque([], "instanceof", L)
        if t == "class_literal":
            return ir.Const(self.text(n), L)
        if t in ("switch_expression",):
            sw = self.switch(n)
            fn = ir.Function(name="<switch>", qualname="<switch>", params=[], body=[sw], file=self.path,
                             lang="java", loc=L, cls=self.cls_stack[-1] if self.cls_stack else None)
            return ir.Call(ir.Lambda(fn, L), [], {}, L)
        if t == "method_reference":
            return ir.Opaque([], "methodref", L)
        if t in ("type_identifier", "scoped_type_identifier", "generic_type"):
            return ir.Name(strip_generics(self.text(n)).rsplit(".", 1)[-1], L)
        return self.opaque(n)

    def scoped(self, n):
        parts = self.text(n).split(".")
        e = ir.Name(parts[0], self.loc(n))
        for p in parts[1:]:
            e = ir.Attr(e, p, self.loc(n))
        return e

    def args(self, n):
        if n is None:
            return []
        return [self.expr(c) for c in self.named(n)]
