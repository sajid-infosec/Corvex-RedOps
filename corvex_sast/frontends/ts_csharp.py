"""C# frontend (tree-sitter-c-sharp) -> IR."""
from __future__ import annotations

import re

from .. import ir
from .ts_base import TSLowerer, parse_tree, strip_generics, unescape

_CMP = {"==", "!=", "<", ">", "<=", ">="}
_NUM = {"int", "long", "short", "byte", "uint", "ulong", "double", "float", "decimal", "bool", "Guid"}


def parse(source: str, relpath: str, lang: str = "csharp") -> ir.Module:
    tree, data = parse_tree(source, "csharp")
    return CSLowerer(relpath, source, data).lower(tree.root_node)


class CSLowerer(TSLowerer):
    lang = "csharp"

    def __init__(self, *a):
        super().__init__(*a)
        self.ns = ""
        self.cls_stack = []
        self.anon = 0

    def lower(self, root) -> ir.Module:
        m = self.mod
        self.collect_comments(root)
        top = []
        self.decls(self.named(root), top)
        m.package = self.ns
        m.name = self.ns or re.sub(r"\.cs$", "", self.path)
        m.toplevel = ir.Function(name="<module>", qualname=f"{m.name}.<module>", params=[], body=top,
                                 file=self.path, lang="csharp", loc=ir.Loc(1))
        return m

    def decls(self, nodes, top):
        for c in nodes:
            t = c.type
            if t == "using_directive":
                kids = self.named(c)
                if len(kids) == 2 and kids[0].type == "identifier":          # using Alias = X.Y;
                    self.mod.imports[self.text(kids[0])] = self.text(kids[1])
            elif t in ("namespace_declaration", "file_scoped_namespace_declaration"):
                nm = self.f(c, "name")
                if nm is not None:
                    self.ns = self.text(nm)
                body = self.f(c, "body")
                if body is not None:
                    self.decls(self.named(body), top)
                elif t == "file_scoped_namespace_declaration":
                    self.decls([k for k in self.named(c) if k is not nm], top)
            elif t in ("class_declaration", "struct_declaration", "interface_declaration", "record_declaration",
                       "record_struct_declaration"):
                self.class_decl(c, self.ns)
            elif t == "global_statement":
                for k in self.named(c):
                    r = self.stmt(k)
                    if r is not None:
                        top.extend(r if isinstance(r, list) else [r])

    def attrs(self, n):
        out = []
        for c in n.children:
            if c.type == "attribute_list":
                for a in self.named(c):
                    if a.type == "attribute":
                        nm = self.text(self.f(a, "name"))
                        args = [k for k in self.named(a) if k.type == "attribute_argument_list"]
                        out.append((nm.rsplit(".", 1)[-1].replace("Attribute", ""),
                                    self.text(args[0]) if args else ""))
        return out

    def class_decl(self, n, outer):
        name = self.text(self.f(n, "name"))
        qn = f"{outer}.{name}" if outer else name
        bases = []
        for c in self.named(n):
            if c.type == "base_list":
                for k in self.named(c):
                    bases.append(strip_generics(self.text(k)))
        ci = ir.ClassInfo(name=name, qualname=qn, bases=bases, file=self.path, loc=self.loc(n),
                          annotations=self.attrs(n))
        self.mod.classes[qn] = ci
        self.cls_stack.append(qn)
        for m in self.named(self.f(n, "body")):
            t = m.type
            if t in ("method_declaration", "constructor_declaration", "local_function_statement"):
                nm = self.text(self.f(m, "name"))
                fn = self.method(m, nm, qn)
                ci.methods.setdefault(nm, []).append(fn)
            elif t == "field_declaration":
                for vd in self.named(m):
                    if vd.type == "variable_declaration":
                        typ = self.type_text(self.f(vd, "type"))
                        for d in self.named(vd):
                            if d.type == "variable_declarator":
                                nm = self.text(self.f(d, "name"))
                                ci.fields[nm] = typ
                                val = self._decl_value(d)
                                if val is not None:
                                    ci.field_inits[nm] = self.expr(val)
            elif t == "property_declaration":
                nm = self.text(self.f(m, "name"))
                ci.fields[nm] = self.type_text(self.f(m, "type"))
                val = self.f(m, "value")
                if val is not None:
                    ci.field_inits[nm] = self.expr(val)
            elif t in ("class_declaration", "struct_declaration", "record_declaration", "interface_declaration"):
                self.class_decl(m, qn)
        self.cls_stack.pop()
        return ci

    def type_text(self, n):
        if n is None:
            return None
        t = self.text(n)
        if t == "var":
            return None
        return re.sub(r"\s+", "", t).rstrip("?")

    def method(self, n, name, cls):
        params = []
        for p in self.named(self.f(n, "parameters")):
            if p.type == "parameter":
                params.append(ir.Param(self.text(self.f(p, "name")), self.type_text(self.f(p, "type")),
                                       annotations=self.attrs(p),
                                       default=None))
        body = self.f(n, "body")
        if body is not None and body.type == "arrow_expression_clause":
            kids = self.named(body)
            stmts = [ir.Return(self.expr(kids[0]), self.loc(body))] if kids else []
        else:
            stmts = self.block(body)
        mods = " ".join(self.text(c) for c in n.children if c.type == "modifier")
        fn = ir.Function(name=name, qualname=f"{cls}.{name}", params=params, body=stmts, file=self.path,
                         lang="csharp", loc=self.loc(n), decorators=self.attrs(n), cls=cls,
                         is_static="static" in mods, return_type=self.type_text(self.f(n, "returns") or
                                                                                 self.f(n, "type")))
        fn.meta["public"] = "public" in mods
        self.mod.functions.append(fn)
        return fn

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type == "block":
            out = []
            for c in self.named(n):
                r = self.stmt(c)
                if r is not None:
                    out.extend(r if isinstance(r, list) else [r])
            return out
        r = self.stmt(n)
        return [] if r is None else (r if isinstance(r, list) else [r])

    def _decl_value(self, d):
        kids = self.named(d)
        nm = self.f(d, "name")
        rest = [k for k in kids if k != nm and k.type not in ("bracketed_argument_list",)]
        if rest and rest[-1].type == "equals_value_clause":
            ks = self.named(rest[-1])
            return ks[0] if ks else None
        return rest[-1] if rest else None

    def var_decl(self, vd, L):
        out = []
        typ = self.type_text(self.f(vd, "type"))
        for d in self.named(vd):
            if d.type != "variable_declarator":
                continue
            nm = ir.Name(self.text(self.f(d, "name")), self.loc(d))
            val = self._decl_value(d)
            out.append(ir.Assign([nm], self.expr(val) if val is not None else ir.Const(None, L), L, decl_type=typ))
        return out

    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t == "local_declaration_statement":
            out = []
            for vd in self.named(n):
                if vd.type == "variable_declaration":
                    out.extend(self.var_decl(vd, L))
            return out
        if t == "expression_statement":
            kids = self.named(n)
            return self.expr_stmt(kids[0]) if kids else None
        if t == "block":
            return self.block(n)
        if t == "if_statement":
            alt = self.f(n, "alternative")
            return ir.If(self.expr(self.f(n, "condition")), self.block(self.f(n, "consequence")),
                         self.block(alt) if alt is not None else [], L)
        if t == "while_statement":
            return ir.Loop(self.block(self.f(n, "body")), test=self.expr(self.f(n, "condition")), loc=L)
        if t == "do_statement":
            body = self.block(self.f(n, "body"))
            return body + [ir.Loop(body, test=self.expr(self.f(n, "condition")), loc=L)]
        if t == "for_statement":
            init = []
            i = self.f(n, "initializer")
            if i is not None:
                init = self.var_decl(i, L) if i.type == "variable_declaration" else \
                    [x for x in [self.expr_stmt(i)] if x is not None]
            upd = []
            u = self.f(n, "update")
            if u is not None:
                r = self.expr_stmt(u)
                if r is not None:
                    upd = [r]
            c = self.f(n, "condition")
            return ir.Loop(self.block(self.f(n, "body")), test=self.expr(c) if c is not None else None, loc=L,
                           init=init, update=upd)
        if t == "foreach_statement":
            left = self.f(n, "left")
            return ir.Loop(self.block(self.f(n, "body")), target=self.lval(left) if left is not None else None,
                           iter=self.expr(self.f(n, "right")), loc=L)
        if t == "return_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
        if t == "throw_statement":
            return ir.Raise(None, L)
        if t == "break_statement":
            return ir.Break(L)
        if t == "continue_statement":
            return ir.Continue(L)
        if t == "try_statement":
            handlers, fin = [], []
            for c in self.named(n):
                if c.type == "catch_clause":
                    nm = None
                    for k in self.named(c):
                        if k.type == "catch_declaration":
                            x = self.f(k, "name")
                            nm = self.text(x) if x is not None else None
                    handlers.append((nm, self.block(self.f(c, "body"))))
                elif c.type == "finally_clause":
                    for k in self.named(c):
                        if k.type == "block":
                            fin = self.block(k)
            return ir.Try(self.block(self.f(n, "body")), handlers, [], fin, L)
        if t == "using_statement":
            res = []
            for c in self.named(n):
                if c.type == "variable_declaration":
                    res.extend(self.var_decl(c, L))
            return res + self.block(self.f(n, "body"))
        if t == "switch_statement":
            subj = self.expr(self.f(n, "value"))
            cases = []
            for sec in self.named(self.f(n, "body")):
                if sec.type != "switch_section":
                    continue
                pats = []
                default = False
                body = []
                for k in self.named(sec):
                    if k.type in ("constant_pattern",):
                        ks = self.named(k)
                        if ks:
                            pats.append(self.expr(ks[0]))
                    elif k.type in ("case_switch_label", "case_pattern_switch_label"):
                        for x in self.named(k):
                            pats.append(self.expr(x))
                    elif k.type == "default_switch_label":
                        default = True
                    elif k.type.endswith("pattern"):
                        pats.append(ir.Opaque([], "pattern", L))
                    else:
                        r = self.stmt(k)
                        if r is not None:
                            body.extend(r if isinstance(r, list) else [r])
                cases.append((None if default or not pats else pats, None, body))
            return ir.Switch(subj, cases, L, fallthrough=False)
        if t in ("local_function_statement",):
            nm = self.text(self.f(n, "name"))
            fn = self.method(n, nm, self.cls_stack[-1] if self.cls_stack else self.ns)
            return ir.Assign([ir.Name(nm, L)], ir.Lambda(fn, L), L)
        if t in ("checked_statement", "unsafe_statement", "lock_statement", "fixed_statement"):
            return self.block(self.f(n, "body") or (self.named(n)[-1] if self.named(n) else None))
        if t == "labeled_statement":
            kids = self.named(n)
            return self.stmt(kids[-1]) if kids else None
        if t == "yield_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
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
            if op == "??=":
                return ir.Assign([left], ir.Cond(ir.Opaque([], "null", L), right, left, L), L)
            return ir.Assign([left], right, L, aug_op=op[:-1])
        if t in ("postfix_unary_expression", "prefix_unary_expression"):
            kids = self.named(n)
            txt = self.text(n)
            if kids and ("++" in txt or "--" in txt):
                return ir.Assign([self.lval(kids[0])], ir.Const(1, L), L, aug_op="+")
        return ir.ExprStmt(self.expr(n), L)

    def lval(self, n):
        t = n.type
        L = self.loc(n)
        if t == "identifier":
            return ir.Name(self.text(n), L)
        if t == "member_access_expression":
            obj = self.f(n, "expression")
            nm = self.text(self.f(n, "name"))
            if obj is not None and obj.type == "this_expression":
                return ir.Name(nm, L)
            return ir.Attr(self.expr(obj), nm, L)
        if t == "element_access_expression":
            sub = self.f(n, "subscript")
            idx = self._first_arg(sub)
            return ir.Index(self.expr(self.f(n, "expression")), idx, L)
        if t == "parenthesized_expression":
            kids = self.named(n)
            return self.lval(kids[0]) if kids else ir.Opaque([], "lval", L)
        if t == "tuple_expression":
            return ir.ListLit([self.lval(self.named(a)[0]) if a.type == "argument" and self.named(a) else self.lval(a)
                               for a in self.named(n)], L)
        return ir.Opaque([], "lval", L)

    def _first_arg(self, sub):
        if sub is None:
            return None
        for a in self.named(sub):
            ks = self.named(a) if a.type == "argument" else [a]
            if ks:
                return self.expr(ks[-1])
        return None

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
        if t == "this_expression":
            return ir.Name("this", L)
        if t in ("string_literal", "verbatim_string_literal", "raw_string_literal"):
            raw = self.text(n)
            if raw.startswith('@"'):
                return ir.Const(raw[2:-1].replace('""', '"'), L)
            if raw.startswith('"""'):
                return ir.Const(raw.strip('"'), L)
            return ir.Const(unescape(raw[1:-1]), L)
        if t == "character_literal":
            return ir.Const(unescape(self.text(n)[1:-1]), L)
        if t == "interpolated_string_expression":
            parts = []
            for c in self.named(n):
                if c.type in ("string_content", "interpolated_string_text", "interpolated_verbatim_string_text"):
                    parts.append(ir.Const(unescape(self.text(c)), L))
                elif c.type == "interpolation":
                    ks = [k for k in self.named(c) if k.type not in ("interpolation_alignment_clause",
                                                                       "interpolation_format_clause",
                                                                       "interpolation_brace")]
                    if ks:
                        parts.append(self.expr(ks[0]))
            return ir.Concat(parts, L)
        if t == "integer_literal":
            try:
                return ir.Const(int(self.text(n).rstrip("uUlL").replace("_", ""), 0), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "real_literal":
            try:
                return ir.Const(float(self.text(n).rstrip("fFdDmM").replace("_", "")), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "boolean_literal":
            return ir.Const(self.text(n) == "true", L)
        if t == "null_literal":
            return ir.Const(None, L)
        if t == "member_access_expression":
            obj = self.f(n, "expression")
            nm = self.text(self.f(n, "name"))
            if obj is not None and obj.type == "this_expression":
                return ir.Name(nm, L)
            return ir.Attr(self.expr(obj), nm, L)
        if t == "conditional_access_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "invocation_expression":
            fn = self.f(n, "function")
            args = self.args(self.f(n, "arguments"))
            if fn is not None and fn.type == "member_access_expression":
                obj = self.f(fn, "expression")
                nm = self.text(self.f(fn, "name"))
                nm = re.sub(r"<.*>", "", nm)
                if obj is not None and obj.type == "this_expression":
                    return ir.Call(ir.Name(nm, L), args, {}, L)
                if nm.startswith("Map") and nm[3:] in ("", "Get", "Post", "Put", "Delete", "Patch", "Methods"):
                    for a in args:
                        if isinstance(a, ir.Lambda):
                            a.func.meta["handler"] = nm
                return ir.Call(ir.Attr(self.expr(obj), nm, L), args, {}, L)
            if fn is not None and fn.type == "generic_name":
                return ir.Call(ir.Name(re.sub(r"<.*>", "", self.text(fn)), L), args, {}, L)
            return ir.Call(self.expr(fn), args, {}, L)
        if t in ("object_creation_expression", "implicit_object_creation_expression"):
            tn = strip_generics(self.type_text(self.f(n, "type")) or "object")
            args = self.args(self.f(n, "arguments"))
            kw = {}
            init = self.f(n, "initializer")
            if init is not None:
                for a in self.named(init):
                    if a.type == "assignment_expression":
                        kw[self.text(self.f(a, "left")).strip()] = self.expr(self.f(a, "right"))
                    else:
                        args.append(self.expr(a))
            return ir.Call(ir.Name(tn.rsplit(".", 1)[-1], L), args, kw, L, new=True, type_name=tn)
        if t == "element_access_expression":
            return ir.Index(self.expr(self.f(n, "expression")), self._first_arg(self.f(n, "subscript")), L)
        if t == "binary_expression":
            op = self.text(self.f(n, "operator"))
            left = self.expr(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op in ("&&", "||"):
                return ir.BoolOp("and" if op == "&&" else "or", [left, right], L)
            if op == "??":
                return ir.Cond(ir.Opaque([], "null", L), left, right, L)
            if op in _CMP:
                return ir.Compare(op, left, right, L)
            if op in ("is", "as"):
                return left if op == "as" else ir.Opaque([], "is", L)
            return ir.BinOp(op, left, right, L)
        if t == "prefix_unary_expression":
            kids = self.named(n)
            op = self.text(n)[:1]
            operand = self.expr(kids[0]) if kids else ir.Const(None, L)
            if op == "!":
                return ir.Not(operand, L)
            return ir.UnaryOp(op, operand, L)
        if t in ("postfix_unary_expression", "parenthesized_expression", "await_expression", "checked_expression",
                 "ref_expression", "refvalue_expression"):
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "cast_expression":
            ty = self.type_text(self.f(n, "type"))
            v = self.expr(self.f(n, "value"))
            if ty in _NUM:
                return ir.Call(ir.Name("$numconv", L), [v], {}, L)
            return v
        if t == "conditional_expression":
            return ir.Cond(self.expr(self.f(n, "condition")), self.expr(self.f(n, "consequence")),
                           self.expr(self.f(n, "alternative")), L)
        if t == "assignment_expression":
            return self.expr(self.f(n, "right"))
        if t in ("lambda_expression", "anonymous_method_expression"):
            params = []
            ps = self.f(n, "parameters")
            if ps is not None:
                if ps.type == "implicit_parameter" or ps.type == "identifier":
                    params.append(ir.Param(self.text(ps)))
                else:
                    for p in self.named(ps):
                        nm = self.f(p, "name")
                        params.append(ir.Param(self.text(nm) if nm is not None else self.text(p),
                                               annotations=self.attrs(p),
                                               type=self.type_text(self.f(p, "type"))))
            body = self.f(n, "body")
            stmts = self.block(body) if body is not None and body.type == "block" else \
                [ir.Return(self.expr(body), L)]
            self.anon += 1
            fn = ir.Function(name=f"<lambda{self.anon}>", qualname=f"{self.ns}.<lambda{self.anon}>", params=params,
                             body=stmts, file=self.path, lang="csharp", loc=L,
                             cls=self.cls_stack[-1] if self.cls_stack else None)
            self.mod.functions.append(fn)
            return ir.Lambda(fn, L)
        if t in ("array_creation_expression", "implicit_array_creation_expression", "initializer_expression",
                 "collection_expression"):
            vals = []
            for c in self.named(n):
                if c.type == "initializer_expression":
                    vals.extend(self.expr(x) for x in self.named(c))
                elif c.type in ("array_type", "predefined_type"):
                    continue
                else:
                    vals.append(self.expr(c))
            return ir.ListLit(vals, L)
        if t in ("typeof_expression", "sizeof_expression", "default_expression", "is_pattern_expression",
                 "is_expression"):
            return ir.Opaque([], t, L)
        if t in ("qualified_name", "generic_name", "predefined_type"):
            return self.scoped(self.text(n), L)
        if t == "tuple_expression":
            return ir.ListLit([self.expr(self.named(a)[0]) if a.type == "argument" and self.named(a) else self.expr(a)
                               for a in self.named(n)], L)
        return self.opaque(n)

    def scoped(self, text, L):
        parts = re.sub(r"<.*>", "", text).split(".")
        e = ir.Name(parts[0], L)
        for p in parts[1:]:
            e = ir.Attr(e, p, L)
        return e

    def args(self, n):
        if n is None:
            return []
        out = []
        for a in self.named(n):
            if a.type == "argument":
                ks = [k for k in self.named(a) if k.type not in ("name_colon",)]
                if ks:
                    out.append(self.expr(ks[-1]))
            else:
                out.append(self.expr(a))
        return out
