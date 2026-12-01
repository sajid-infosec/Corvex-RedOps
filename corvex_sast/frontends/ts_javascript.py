"""JavaScript / TypeScript / JSX frontend (tree-sitter-javascript, tree-sitter-typescript) -> IR."""
from __future__ import annotations

import re

from .. import ir
from .ts_base import TSLowerer, parse_tree, unescape

_CMP = {"==", "===", "!=", "!==", "<", ">", "<=", ">="}
_ROUTE_VERBS = {"get", "post", "put", "delete", "patch", "all", "use", "options", "head", "route", "handle",
                "on", "createServer", "listen", "register", "addRoute", "any", "addEventListener"}


def parse(source: str, relpath: str, lang: str = "javascript") -> ir.Module:
    gl = "javascript"
    if lang == "typescript":
        gl = "tsx" if relpath.lower().endswith(".tsx") else "typescript"
    tree, data = parse_tree(source, gl)
    lw = JSLowerer(relpath, source, data, lang)
    return lw.lower(tree.root_node)


class JSLowerer(TSLowerer):
    lang = "javascript"

    def __init__(self, relpath, source, data, lang):
        self.lang = lang
        super().__init__(relpath, source, data)
        self.fn_stack = []
        self.cls_stack = []
        self.anon = 0

    # ------------------------------------------------------------------ module
    def lower(self, root) -> ir.Module:
        m = self.mod
        p = self.path
        m.name = re.sub(r"\.(m|c)?[jt]sx?$", "", p)
        if m.name.endswith("/index"):
            m.name = m.name[: -len("/index")]
        self.collect_comments(root)
        body = self.stmts(self.named(root))
        m.toplevel = ir.Function(name="<module>", qualname=f"{m.name}.<module>", params=[], body=body,
                                 file=self.path, lang=self.lang, loc=ir.Loc(1))
        return m

    def stmts(self, nodes) -> list:
        out = []
        for c in nodes:
            r = self.stmt(c)
            if r is None:
                continue
            if isinstance(r, list):
                out.extend(r)
            else:
                out.append(r)
        return out

    def block(self, n) -> list:
        if n is None:
            return []
        if n.type in ("statement_block", "class_body", "else_clause", "finally_clause"):
            kids = self.named(n)
            if n.type in ("else_clause", "finally_clause") and kids and kids[0].type == "statement_block":
                return self.block(kids[0])
            return self.stmts(kids)
        r = self.stmt(n)
        return [] if r is None else (r if isinstance(r, list) else [r])

    # ------------------------------------------------------------------ imports
    def resolve_module(self, mod: str) -> str:
        """'./db' imported from 'src/server.js' -> 'src/db' (the module name of src/db.js)."""
        if not mod.startswith("."):
            return mod
        import posixpath
        base = posixpath.dirname(self.path)
        p = posixpath.normpath(posixpath.join(base, mod))
        p = re.sub(r"\.(m|c)?[jt]sx?$", "", p)
        if p.endswith("/index"):
            p = p[: -len("/index")]
        return p.lstrip("./") if p.startswith("./") else p

    def add_import(self, n):
        src = self.f(n, "source")
        if src is None:
            return
        mod = self.resolve_module(self.strval(src))
        for c in self.named(n):
            if c.type != "import_clause":
                continue
            for k in self.named(c):
                if k.type == "identifier":
                    self.mod.imports[self.text(k)] = mod
                elif k.type == "namespace_import":
                    for i in self.named(k):
                        self.mod.imports[self.text(i)] = mod
                elif k.type == "named_imports":
                    for spec in self.named(k):
                        if spec.type != "import_specifier":
                            continue
                        nm = self.text(self.f(spec, "name"))
                        al = self.f(spec, "alias")
                        self.mod.imports[self.text(al) if al is not None else nm] = f"{mod}.{nm}"

    def require_target(self, v):
        """'m' for require('m'), 'm.x' for require('m').x, else None."""
        if v is None:
            return None
        if v.type == "await_expression":
            kids = self.named(v)
            return self.require_target(kids[0]) if kids else None
        if v.type == "call_expression":
            fn = self.f(v, "function")
            if fn is not None and fn.type == "identifier" and self.text(fn) in ("require", "import"):
                args = self.named(self.f(v, "arguments"))
                if args and args[0].type == "string":
                    return self.resolve_module(self.strval(args[0]))
        if v.type == "member_expression":
            base = self.require_target(self.f(v, "object"))
            if base:
                return f"{base}.{self.text(self.f(v, 'property'))}"
        return None

    # ------------------------------------------------------------------ statements
    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t in ("comment", "empty_statement", "hash_bang_line", "debugger_statement"):
            return None
        if t == "import_statement":
            self.add_import(n)
            return None
        if t in ("lexical_declaration", "variable_declaration"):
            out = []
            for d in self.named(n):
                if d.type != "variable_declarator":
                    continue
                name = self.f(d, "name")
                val = self.f(d, "value")
                typ = self.type_of(d)
                req = self.require_target(val)
                if req and name is not None:
                    if name.type == "identifier":
                        self.mod.imports[self.text(name)] = req
                        continue
                    if name.type == "object_pattern":
                        for k, al in self.pattern_props(name):
                            self.mod.imports[al] = f"{req}.{k}"
                        continue
                if val is None:
                    if name is not None and name.type == "identifier":
                        out.append(ir.Assign([ir.Name(self.text(name), L)], ir.Const(None, L), L, decl_type=typ))
                    continue
                out.extend(self.destructure(name, self.expr(val), L, typ))
            return out
        if t == "expression_statement":
            kids = self.named(n)
            return self.expr_stmt(kids[0]) if kids else None
        if t in ("function_declaration", "generator_function_declaration", "function_signature"):
            fn = self.function(n, self.text(self.f(n, "name")))
            if fn is None:
                return None
            return ir.Assign([ir.Name(fn.name, L)], ir.Lambda(fn, L), L)
        if t in ("class_declaration", "abstract_class_declaration", "class"):
            self.class_decl(n)
            nm = self.f(n, "name")
            return None
        if t == "export_statement":
            d = self.f(n, "declaration")
            if d is not None:
                return self.stmt(d)
            v = self.f(n, "value")
            if v is not None:
                if v.type in ("function_expression", "arrow_function", "function", "class"):
                    e = self.expr(v)
                    if isinstance(e, ir.Lambda):
                        e.func.meta["export_default"] = True
                    return ir.Assign([ir.Name("default", L)], e, L)
                return ir.ExprStmt(self.expr(v), L)
            for k in self.named(n):
                if k.type in ("function_declaration", "class_declaration", "lexical_declaration",
                              "variable_declaration"):
                    return self.stmt(k)
            return None
        if t == "if_statement":
            return ir.If(self.cond(self.f(n, "condition")), self.block(self.f(n, "consequence")),
                         self.block(self.f(n, "alternative")), L)
        if t == "statement_block":
            return self.block(n)
        if t in ("while_statement",):
            return ir.Loop(self.block(self.f(n, "body")), test=self.cond(self.f(n, "condition")), loc=L)
        if t == "do_statement":
            body = self.block(self.f(n, "body"))
            return body + [ir.Loop(body, test=self.cond(self.f(n, "condition")), loc=L)]
        if t == "for_statement":
            init = []
            i = self.f(n, "initializer")
            if i is not None:
                r = self.stmt(i)
                if r is not None:
                    init = r if isinstance(r, list) else [r]
            c = self.f(n, "condition")
            test = None
            if c is not None and c.type != "empty_statement":
                cc = self.named(c) if c.type == "expression_statement" else [c]
                test = self.expr(cc[0]) if cc else None
            upd = []
            u = self.f(n, "increment")
            if u is not None:
                r = self.expr_stmt(u)
                if r is not None:
                    upd = r if isinstance(r, list) else [r]
            return ir.Loop(self.block(self.f(n, "body")), test=test, loc=L, init=init, update=upd)
        if t == "for_in_statement":
            left = self.f(n, "left")
            tgt = self.target(left) if left is not None else None
            is_in = any((not c.is_named) and self.text(c) == "in" for c in n.children)
            it = self.expr(self.f(n, "right"))
            if is_in:
                it = ir.Call(ir.Attr(ir.Name("Object", L), "keys", L), [it], {}, L)
            return ir.Loop(self.block(self.f(n, "body")), target=tgt, iter=it, loc=L)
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
        if t == "try_statement":
            handlers = []
            h = self.f(n, "handler")
            if h is not None:
                p = self.f(h, "parameter")
                handlers.append((self.text(p) if p is not None and p.type == "identifier" else None,
                                 self.block(self.f(h, "body"))))
            fin = self.f(n, "finalizer")
            return ir.Try(self.block(self.f(n, "body")), handlers, [], self.block(fin) if fin is not None else [], L)
        if t == "switch_statement":
            subj = self.cond(self.f(n, "value"))
            cases = []
            for c in self.named(self.f(n, "body")):
                body = []
                for b in self.fs(c, "body"):
                    r = self.stmt(b)
                    if r is not None:
                        body.extend(r if isinstance(r, list) else [r])
                if c.type == "switch_default":
                    cases.append((None, None, body))
                else:
                    v = self.f(c, "value")
                    cases.append(([self.expr(v)] if v is not None else None, None, body))
            return ir.Switch(subj, cases, L, fallthrough=True)
        if t == "labeled_statement":
            b = self.f(n, "body")
            return self.stmt(b) if b is not None else None
        if t in ("interface_declaration", "type_alias_declaration", "enum_declaration", "ambient_declaration",
                 "module", "internal_module", "import_alias"):
            return None
        if t.endswith("expression") or t in ("call_expression", "identifier"):
            return self.expr_stmt(n)
        return None

    def expr_stmt(self, n):
        L = self.loc(n)
        t = n.type
        if t == "assignment_expression":
            left = self.f(n, "left")
            right = self.f(n, "right")
            req = self.require_target(right)
            if req and left is not None and left.type == "identifier":
                self.mod.imports[self.text(left)] = req
                return None
            return self.destructure(left, self.expr(right), L, None) if left is not None else None
        if t == "augmented_assignment_expression":
            op = self.text(self.f(n, "operator"))
            return ir.Assign([self.target(self.f(n, "left"))], self.expr(self.f(n, "right")), L, aug_op=op[:-1])
        if t == "update_expression":
            a = self.f(n, "argument")
            if a is not None:
                return ir.Assign([self.target(a)], ir.Const(1, L), L, aug_op="+")
            return None
        if t == "sequence_expression":
            out = []
            for k in self.named(n):
                r = self.expr_stmt(k)
                if r is not None:
                    out.extend(r if isinstance(r, list) else [r])
            return out
        if t == "parenthesized_expression":
            kids = self.named(n)
            return self.expr_stmt(kids[0]) if kids else None
        return ir.ExprStmt(self.expr(n), L)

    def destructure(self, pat, value, L, typ):
        if pat is None:
            return [ir.ExprStmt(value, L)]
        t = pat.type
        if t in ("identifier", "member_expression", "subscript_expression", "shorthand_property_identifier_pattern"):
            return [ir.Assign([self.target(pat)], value, L, decl_type=typ)]
        if t == "object_pattern":
            out = []
            for k, al in self.pattern_props(pat):
                out.append(ir.Assign([ir.Name(al, L)], ir.Attr(value, k, L), L))
            for c in self.named(pat):
                if c.type == "rest_pattern":
                    for i in self.named(c):
                        out.append(ir.Assign([ir.Name(self.text(i), L)], value, L))
            return out
        if t == "array_pattern":
            out = []
            for i, c in enumerate(self.named(pat)):
                if c.type == "rest_pattern":
                    for k in self.named(c):
                        out.append(ir.Assign([ir.Name(self.text(k), L)], value, L))
                    continue
                if c.type == "assignment_pattern":
                    c = self.f(c, "left")
                out.extend(self.destructure(c, ir.Index(value, ir.Const(i, L), L), L, None))
            return out
        if t == "assignment_pattern":
            return self.destructure(self.f(pat, "left"), value, L, typ)
        return [ir.Assign([self.target(pat)], value, L)]

    def pattern_props(self, pat):
        out = []
        for c in self.named(pat):
            if c.type == "shorthand_property_identifier_pattern":
                nm = self.text(c)
                out.append((nm, nm))
            elif c.type == "pair_pattern":
                k = self.text(self.f(c, "key")).strip("'\"")
                v = self.f(c, "value")
                if v is not None and v.type == "assignment_pattern":
                    v = self.f(v, "left")
                if v is not None and v.type == "identifier":
                    out.append((k, self.text(v)))
            elif c.type == "object_assignment_pattern":
                left = self.f(c, "left")
                if left is not None:
                    nm = self.text(left)
                    out.append((nm, nm))
        return out

    def target(self, n):
        t = n.type
        L = self.loc(n)
        if t in ("identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"):
            return ir.Name(self.text(n), L)
        if t == "member_expression":
            obj = self.f(n, "object")
            prop = self.text(self.f(n, "property"))
            if obj is not None and obj.type == "this":
                return ir.Name("this." + prop, L) if False else ir.Attr(ir.Name("this", L), prop, L)
            return ir.Attr(self.expr(obj), prop, L)
        if t == "subscript_expression":
            return ir.Index(self.expr(self.f(n, "object")), self.expr(self.f(n, "index")), L)
        if t == "parenthesized_expression":
            kids = self.named(n)
            return self.target(kids[0]) if kids else ir.Opaque([], "t", L)
        if t in ("non_null_expression", "as_expression"):
            kids = self.named(n)
            return self.target(kids[0]) if kids else ir.Opaque([], "t", L)
        if t == "array_pattern":
            return ir.ListLit([self.target(c) for c in self.named(n)], L)
        return ir.Opaque([], "target", L)

    def type_of(self, d):
        for c in d.children:
            if c.type == "type_annotation":
                return self.text(c).lstrip(":").strip()
        return None

    # ------------------------------------------------------------------ functions / classes
    def params(self, n):
        out = []
        ps = self.f(n, "parameters")
        if ps is None:
            p = self.f(n, "parameter")
            if p is not None:
                out.append(ir.Param(self.text(p)))
            return out
        for p in self.named(ps):
            t = p.type
            if t == "identifier":
                out.append(ir.Param(self.text(p)))
            elif t in ("required_parameter", "optional_parameter"):
                pat = self.f(p, "pattern")
                name = self.text(pat) if pat is not None and pat.type == "identifier" else \
                    (f"$p{len(out)}" if pat is not None else "?")
                typ = None
                for c in p.children:
                    if c.type == "type_annotation":
                        typ = self.text(c).lstrip(":").strip()
                anns = []
                for c in p.children:
                    if c.type == "decorator":
                        txt = self.text(c).lstrip("@")
                        anns.append((txt.split("(")[0].rsplit(".", 1)[-1], txt))
                prm = ir.Param(name, typ, annotations=anns)
                if pat is not None and pat.type == "object_pattern":
                    prm.meta = self.pattern_props(pat)
                out.append(prm)
            elif t == "assignment_pattern":
                left = self.f(p, "left")
                out.append(ir.Param(self.text(left) if left is not None and left.type == "identifier" else "?",
                                    default=self.expr(self.f(p, "right"))))
            elif t == "rest_pattern":
                kids = self.named(p)
                out.append(ir.Param("*" + (self.text(kids[0]) if kids else "rest")))
            elif t == "object_pattern":
                prm = ir.Param(f"$p{len(out)}")
                prm.meta = self.pattern_props(p)
                out.append(prm)
            elif t == "array_pattern":
                out.append(ir.Param(f"$p{len(out)}"))
        return out

    def function(self, n, name, cls=None):
        if n.type == "function_signature":
            return None
        name = name or f"<anon{self.anon}>"
        self.anon += 1
        params = self.params(n)
        qual_base = cls or self.mod.name
        qn = f"{qual_base}.{name}"
        self.fn_stack.append(qn)
        body = self.f(n, "body")
        pre = []
        for p in params:
            for k, al in getattr(p, "meta", None) or []:
                pre.append(ir.Assign([ir.Name(al)], ir.Attr(ir.Name(p.name), k), self.loc(n)))
        if body is None:
            stmts = []
        elif body.type == "statement_block":
            stmts = self.block(body)
        else:
            stmts = [ir.Return(self.expr(body), self.loc(body))]
        self.fn_stack.pop()
        decs = []
        for c in n.children:
            if c.type == "decorator":
                txt = self.text(c).lstrip("@")
                decs.append((txt.split("(")[0].rsplit(".", 1)[-1], txt))
        fn = ir.Function(name=name, qualname=qn, params=params, body=pre + stmts, file=self.path, lang=self.lang,
                         loc=self.loc(n), cls=cls, decorators=decs,
                         is_static=any(self.text(c) == "static" for c in n.children if not c.is_named))
        self.mod.functions.append(fn)
        return fn

    def class_decl(self, n):
        name = self.text(self.f(n, "name")) or f"Class{self.anon}"
        qn = f"{self.mod.name}.{name}"
        bases = []
        decs = []
        for c in n.children:
            if c.type == "class_heritage":
                for k in self.named(c):
                    if k.type in ("extends_clause", "implements_clause"):
                        for v in self.named(k):
                            bases.append(self.text(v).split("<")[0])
                    else:
                        bases.append(self.text(k).split("<")[0])
            elif c.type == "decorator":
                txt = self.text(c).lstrip("@")
                decs.append((txt.split("(")[0], txt))
        ci = ir.ClassInfo(name=name, qualname=qn, bases=bases, file=self.path, loc=self.loc(n), annotations=decs)
        self.mod.classes[qn] = ci
        self.mod.imports.setdefault(name, qn)
        self.cls_stack.append(qn)
        pending = []
        for m in self.named(self.f(n, "body")):
            if m.type == "decorator":
                txt = self.text(m).lstrip("@")
                pending.append((txt.split("(")[0].rsplit(".", 1)[-1], txt))
                continue
            if m.type in ("method_definition", "method_signature", "abstract_method_signature"):
                nm = self.text(self.f(m, "name"))
                if nm == "constructor":
                    # TypeScript parameter properties: constructor(private readonly ds: DataSource)
                    for prm in self.named(self.f(m, "parameters")):
                        if prm.type in ("required_parameter", "optional_parameter") and any(
                                c.type in ("accessibility_modifier", "readonly", "override_modifier")
                                for c in prm.children):
                            pat = self.f(prm, "pattern")
                            ta = next((c for c in prm.children if c.type == "type_annotation"), None)
                            if pat is not None and pat.type == "identifier":
                                ci.fields[self.text(pat)] = self.text(ta).lstrip(":").strip() if ta else None
                fn = self.function(m, nm, cls=qn)
                if fn is not None:
                    fn.meta["class_decorators"] = decs
                    fn.decorators = pending + list(fn.decorators)
                    ci.methods.setdefault(nm, []).append(fn)
                pending = []
                continue
            pending = []
            if m.type in ("field_definition", "public_field_definition"):
                prop = self.f(m, "property") or self.f(m, "name")
                val = self.f(m, "value")
                if prop is not None:
                    ta = next((c for c in m.children if c.type == "type_annotation"), None)
                    ci.fields[self.text(prop)] = self.text(ta).lstrip(":").strip() if ta else None
                    if val is not None:
                        ci.field_inits[self.text(prop)] = self.expr(val)
        self.cls_stack.pop()
        return ci

    # ------------------------------------------------------------------ expressions
    def cond(self, n):
        if n is None:
            return ir.Const(True)
        if n.type == "parenthesized_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(True)
        return self.expr(n)

    def strval(self, n):
        raw = self.text(n)
        if len(raw) >= 2 and raw[0] in "'\"`":
            return unescape(raw[1:-1])
        return raw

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
        if t in ("identifier", "shorthand_property_identifier", "property_identifier"):
            nm = self.text(n)
            if nm == "undefined":
                return ir.Const(None, L)
            return ir.Name(nm, L)
        if t == "this":
            return ir.Name("this", L)
        if t == "string":
            return ir.Const(self.strval(n), L)
        if t == "template_string":
            parts = []
            for c in n.named_children:
                if c.type == "template_substitution":
                    kids = self.named(c)
                    parts.append(self.expr(kids[0]) if kids else ir.Const(""))
                elif c.type in ("string_fragment", "escape_sequence"):
                    parts.append(ir.Const(unescape(self.text(c)), L))
            return ir.Concat(parts, L)
        if t == "number":
            s = self.text(n).replace("_", "").rstrip("n")
            try:
                v = int(s, 0) if re.match(r"^(0[xob])?[0-9a-fA-F]+$", s) and not re.match(r"^0\d", s) else float(s)
                if isinstance(v, float) and v.is_integer() and "." not in s and "e" not in s.lower():
                    v = int(v)
                return ir.Const(v, L)
            except ValueError:
                return ir.Const(None, L)
        if t in ("true", "false"):
            return ir.Const(t == "true", L)
        if t in ("null", "undefined"):
            return ir.Const(None, L)
        if t == "regex":
            return ir.Const(self.text(n), L)
        if t == "member_expression":
            obj = self.f(n, "object")
            prop = self.text(self.f(n, "property"))
            return ir.Attr(self.expr(obj), prop, L)
        if t == "subscript_expression":
            return ir.Index(self.expr(self.f(n, "object")), self.expr(self.f(n, "index")), L)
        if t == "call_expression":
            fn = self.f(n, "function")
            argn = self.f(n, "arguments")
            if argn is not None and argn.type == "template_string":
                tag = self.text(fn)
                sub = self.expr(argn)
                if re.search(r"(^|\.)(sql|SQL|raw)$", tag) and not tag.endswith("raw"):
                    return ir.Call(ir.Name("$sqltag", L), [sub], {}, L)
                return ir.Call(self.expr(fn), [sub], {}, L)
            if fn is not None and fn.type == "identifier" and self.text(fn) == "require":
                req = self.require_target(n)
                if req:
                    # inline require('m').x(...): bind a synthetic import so the call qualifies as m.x
                    alias = "__require_" + re.sub(r"\W", "_", req)
                    self.mod.imports[alias] = req
                    return ir.Name(alias, L)
            args = self.args(argn)
            if fn is not None and fn.type == "import":
                return ir.Opaque(args, "import", L)
            call = ir.Call(self.expr(fn), args, {}, L)
            self.mark_handlers(fn, argn)
            return call
        if t == "new_expression":
            ctor = self.f(n, "constructor")
            args = self.args(self.f(n, "arguments"))
            tn = self.text(ctor)
            return ir.Call(self.expr(ctor), args, {}, L, new=True, type_name=tn)
        if t == "binary_expression":
            op = self.text(self.f(n, "operator"))
            left = self.expr(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op in ("&&", "||", "??"):
                return ir.BoolOp("and" if op == "&&" else "or", [left, right], L)
            if op in _CMP:
                return ir.Compare(op, left, right, L)
            if op == "in":
                return ir.Compare("in", left, right, L)
            if op == "instanceof":
                return ir.Opaque([], "instanceof", L)
            return ir.BinOp(op, left, right, L)
        if t == "unary_expression":
            op = self.text(self.f(n, "operator"))
            arg = self.expr(self.f(n, "argument"))
            if op == "!":
                return ir.Not(arg, L)
            if op in ("typeof", "void", "delete"):
                return ir.Opaque([], op, L)
            return ir.UnaryOp(op, arg, L)
        if t == "update_expression":
            a = self.f(n, "argument")
            return self.expr(a)
        if t == "ternary_expression":
            return ir.Cond(self.expr(self.f(n, "condition")), self.expr(self.f(n, "consequence")),
                           self.expr(self.f(n, "alternative")), L)
        if t in ("parenthesized_expression", "await_expression", "non_null_expression", "as_expression",
                 "satisfies_expression", "type_assertion", "spread_element"):
            kids = [k for k in self.named(n) if not k.type.endswith("type") and k.type != "type_identifier"]
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t in ("assignment_expression", "augmented_assignment_expression"):
            return self.expr(self.f(n, "right"))
        if t == "sequence_expression":
            kids = self.named(n)
            return self.expr(kids[-1]) if kids else ir.Const(None, L)
        if t in ("arrow_function", "function_expression", "function", "generator_function"):
            nm = self.f(n, "name")
            fn = self.function(n, self.text(nm) if nm is not None else None,
                               cls=self.cls_stack[-1] if self.cls_stack else None)
            return ir.Lambda(fn, L) if fn is not None else ir.Const(None, L)
        if t == "object":
            keys, vals = [], []
            for c in self.named(n):
                if c.type == "pair":
                    k = self.f(c, "key")
                    kt = self.text(k)
                    if k.type in ("string",):
                        kt = self.strval(k)
                    elif k.type == "computed_property_name":
                        kk = self.named(k)
                        keys.append(self.expr(kk[0]) if kk else ir.Const(None))
                        vals.append(self.expr(self.f(c, "value")))
                        continue
                    keys.append(ir.Const(kt, L))
                    vals.append(self.expr(self.f(c, "value")))
                elif c.type == "shorthand_property_identifier":
                    keys.append(ir.Const(self.text(c), L))
                    vals.append(ir.Name(self.text(c), L))
                elif c.type == "spread_element":
                    kids = self.named(c)
                    keys.append(None)
                    vals.append(self.expr(kids[0]) if kids else ir.Const(None))
                elif c.type == "method_definition":
                    nm = self.text(self.f(c, "name"))
                    fn = self.function(c, nm)
                    keys.append(ir.Const(nm, L))
                    vals.append(ir.Lambda(fn, L))
            return ir.DictLit(keys, vals, L)
        if t == "array":
            return ir.ListLit([self.expr(c) for c in self.named(n)], L)
        if t in ("jsx_element", "jsx_self_closing_element", "jsx_fragment"):
            return self.jsx(n)
        if t == "class":
            self.class_decl(n)
            return ir.Const(None, L)
        return self.opaque(n)

    def jsx(self, n):
        """JSX: only dangerouslySetInnerHTML and href/src attributes are interesting."""
        L = self.loc(n)
        out = []
        stack = [n]
        while stack:
            k = stack.pop()
            if k.type == "jsx_attribute":
                kids = self.named(k)
                if len(kids) >= 2:
                    name = self.text(kids[0])
                    val = kids[1]
                    if val.type == "jsx_expression":
                        vk = self.named(val)
                        if vk:
                            ev = self.expr(vk[0])
                            if name == "dangerouslySetInnerHTML":
                                out.append(ir.Call(ir.Name("$jsx_dangerouslySetInnerHTML", self.loc(k)),
                                                   [ev], {}, self.loc(k)))
                            elif name in ("href", "src", "action", "formAction"):
                                out.append(ir.Call(ir.Name("$jsx_url_attr", self.loc(k)), [ev], {}, self.loc(k)))
                continue
            if k.type == "jsx_expression":
                for c in self.named(k):
                    if c.type in ("call_expression", "arrow_function", "jsx_element", "jsx_self_closing_element"):
                        out.append(self.expr(c))
                continue
            stack.extend(k.named_children)
        return ir.Opaque(out, "jsx", L)

    def args(self, n):
        if n is None:
            return []
        return [self.expr(c) for c in self.named(n)]

    def mark_handlers(self, fn, argn):
        """``app.get('/p', (req, res) => ...)``: mark callback functions as HTTP handlers."""
        if fn is None or fn.type != "member_expression" or argn is None:
            return
        verb = self.text(self.f(fn, "property"))
        if verb not in _ROUTE_VERBS:
            return
        route = None
        for a in self.named(argn):
            if a.type == "string" and route is None:
                route = self.strval(a)
        for f in self.mod.functions[-8:]:
            if f.loc.line >= argn.start_point[0] + 1 and f.loc.end_line <= argn.end_point[0] + 1:
                if f.params and f.meta.get("handler") is None and f.name.startswith("<anon"):
                    f.meta["handler"] = verb
                    f.meta["route"] = route
