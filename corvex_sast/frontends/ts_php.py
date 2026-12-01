"""PHP frontend (tree-sitter-php) -> IR."""
from __future__ import annotations

import re

from .. import ir
from .ts_base import TSLowerer, parse_tree, unescape

_CMP = {"==", "===", "!=", "!==", "<>", "<", ">", "<=", ">="}
_CASTS = {"int": "intval", "integer": "intval", "float": "floatval", "double": "floatval", "bool": "boolval",
          "boolean": "boolval"}


def parse(source: str, relpath: str, lang: str = "php") -> ir.Module:
    tree, data = parse_tree(source, "php")
    return PHPLowerer(relpath, source, data).lower(tree.root_node)


def _qn(text: str) -> str:
    return text.strip("\\").replace("\\", ".")


class PHPLowerer(TSLowerer):
    lang = "php"

    def __init__(self, *a):
        super().__init__(*a)
        self.ns = ""
        self.cls_stack = []
        self.anon = 0

    def lower(self, root) -> ir.Module:
        m = self.mod
        self.collect_comments(root)
        body = self.stmts(list(root.named_children))
        m.name = self.ns or re.sub(r"\.php\w*$", "", self.path)
        m.package = self.ns
        m.toplevel = ir.Function(name="<module>", qualname=f"{m.name}.<module>", params=[], body=body,
                                 file=self.path, lang="php", loc=ir.Loc(1))
        return m

    # ------------------------------------------------------------------ statements
    def stmts(self, nodes) -> list:
        out = []
        echo_next = False
        for c in nodes:
            if c.type == "text_interpolation":
                kids = [k for k in c.children]
                echo_next = bool(kids) and kids[-1].type == "php_tag" and self.text(kids[-1]).startswith("<?=")
                continue
            if c.type == "php_tag":
                echo_next = self.text(c).startswith("<?=")
                continue
            if c.type in ("comment", "text"):
                continue
            if echo_next and c.type == "expression_statement":
                kids = self.named(c)
                if kids:
                    L = self.loc(c)
                    out.append(ir.ExprStmt(ir.Call(ir.Name("echo", L), [self.expr(kids[0])], {}, L), L))
                echo_next = False
                continue
            echo_next = False
            r = self.stmt(c)
            if r is None:
                continue
            out.extend(r if isinstance(r, list) else [r])
        return out

    def block(self, n) -> list:
        if n is None:
            return []
        if n.type in ("compound_statement", "colon_block", "declaration_list"):
            return self.stmts(list(n.named_children))
        if n.type in ("else_clause", "else_if_clause"):
            b = self.f(n, "body")
            return self.block(b) if b is not None else self.stmts(self.named(n))
        r = self.stmt(n)
        return [] if r is None else (r if isinstance(r, list) else [r])

    def stmt(self, n):
        t = n.type
        L = self.loc(n)
        if t == "namespace_definition":
            nm = self.f(n, "name")
            if nm is not None:
                self.ns = _qn(self.text(nm))
            b = self.f(n, "body")
            return self.block(b) if b is not None else None
        if t == "namespace_use_declaration":
            for cl in self.named(n):
                if cl.type == "namespace_use_clause":
                    q = None
                    alias = None
                    for k in self.named(cl):
                        if k.type in ("qualified_name", "name"):
                            if q is None:
                                q = _qn(self.text(k))
                            else:
                                alias = self.text(k)
                        elif k.type == "namespace_aliasing_clause":
                            alias = self.text(self.named(k)[0]) if self.named(k) else None
                    if q:
                        self.mod.imports[alias or q.rsplit(".", 1)[-1]] = q
            return None
        if t == "expression_statement":
            kids = self.named(n)
            return self.expr_stmt(kids[0]) if kids else None
        if t == "echo_statement":
            args = []
            for k in self.named(n):
                if k.type == "sequence_expression":
                    args.extend(self.expr(x) for x in self.named(k))
                else:
                    args.append(self.expr(k))
            return ir.ExprStmt(ir.Call(ir.Name("echo", L), args, {}, L), L)
        if t in ("function_definition",):
            fn = self.function(n, self.text(self.f(n, "name")))
            return ir.Assign([ir.Name(fn.name, L)], ir.Lambda(fn, L), L)
        if t in ("class_declaration", "trait_declaration", "interface_declaration", "enum_declaration"):
            self.class_decl(n)
            return None
        if t == "compound_statement":
            return self.block(n)
        if t == "if_statement":
            return self.if_stmt(n)
        if t == "while_statement":
            return ir.Loop(self.block(self.f(n, "body")), test=self.cond(self.f(n, "condition")), loc=L)
        if t == "do_statement":
            body = self.block(self.f(n, "body"))
            return body + [ir.Loop(body, test=self.cond(self.f(n, "condition")), loc=L)]
        if t == "for_statement":
            init = [self.expr_stmt(x) for x in self.fs(n, "initialize")]
            upd = [self.expr_stmt(x) for x in self.fs(n, "update")]
            conds = self.fs(n, "condition")
            return ir.Loop(self.block(self.f(n, "body")), test=self.expr(conds[-1]) if conds else None, loc=L,
                           init=[x for x in init if isinstance(x, ir.Stmt)],
                           update=[x for x in upd if isinstance(x, ir.Stmt)])
        if t == "foreach_statement":
            kids = [k for k in self.named(n) if k.type not in ("compound_statement", "colon_block")]
            body = self.f(n, "body")
            it = self.expr(kids[0]) if kids else ir.Const(None)
            tgt = None
            if len(kids) > 1:
                v = kids[1]
                if v.type == "pair":
                    pk = self.named(v)
                    tgt = self.lval(pk[-1]) if pk else None
                    if len(pk) == 2:
                        pre_key = ir.Assign([self.lval(pk[0])], ir.Opaque([it], "key", L), L)
                        b = [pre_key] + self.block(body)
                        return ir.Loop(b, target=tgt, iter=it, loc=L)
                else:
                    tgt = self.lval(v)
            return ir.Loop(self.block(body), target=tgt, iter=it, loc=L)
        if t == "switch_statement":
            subj = self.cond(self.f(n, "condition"))
            cases = []
            for c in self.named(self.f(n, "body")):
                if c.type == "case_statement":
                    v = self.f(c, "value")
                    body = self.stmts([k for k in self.named(c) if k != v])
                    cases.append(([self.expr(v)], None, body))
                elif c.type == "default_statement":
                    cases.append((None, None, self.stmts(self.named(c))))
            return ir.Switch(subj, cases, L, fallthrough=True)
        if t == "try_statement":
            handlers, fin = [], []
            for c in self.named(n):
                if c.type == "catch_clause":
                    nm = self.f(c, "name")
                    handlers.append((self.text(nm).lstrip("$") if nm is not None else None,
                                     self.block(self.f(c, "body"))))
                elif c.type == "finally_clause":
                    fin = self.block(self.f(c, "body"))
            return ir.Try(self.block(self.f(n, "body")), handlers, [], fin, L)
        if t == "return_statement":
            kids = self.named(n)
            return ir.Return(self.expr(kids[0]) if kids else None, L)
        if t == "break_statement":
            return ir.Break(L)
        if t == "continue_statement":
            return ir.Continue(L)
        if t == "unset_statement":
            return None
        if t in ("global_declaration", "static_variable_declaration", "const_declaration", "declare_statement",
                 "named_label_statement", "goto_statement", "empty_statement"):
            if t == "const_declaration":
                out = []
                for el in self.named(n):
                    if el.type == "const_element":
                        ks = self.named(el)
                        if len(ks) >= 2:
                            out.append(ir.Assign([ir.Name(self.text(ks[0]), L)], self.expr(ks[-1]), L))
                return out
            return None
        if t.endswith("_expression") or t in ("print_intrinsic", "exit_statement"):
            return self.expr_stmt(n)
        return None

    def if_stmt(self, n):
        L = self.loc(n)
        test = self.cond(self.f(n, "condition"))
        body = self.block(self.f(n, "body"))
        alts = self.fs(n, "alternative")
        orelse = []
        if alts:
            # chain: else_if_clause* else_clause?
            orelse = self._alt_chain(alts)
        return ir.If(test, body, orelse, L)

    def _alt_chain(self, alts):
        if not alts:
            return []
        a = alts[0]
        if a.type == "else_if_clause":
            return [ir.If(self.cond(self.f(a, "condition")), self.block(self.f(a, "body")),
                          self._alt_chain(alts[1:]), self.loc(a))]
        return self.block(a)

    def expr_stmt(self, n):
        L = self.loc(n)
        t = n.type
        if t == "assignment_expression" or t == "reference_assignment_expression":
            return ir.Assign([self.lval(self.f(n, "left"))], self.expr(self.f(n, "right")), L)
        if t == "augmented_assignment_expression":
            op = self.text(self.f(n, "operator"))
            return ir.Assign([self.lval(self.f(n, "left"))], self.expr(self.f(n, "right")), L,
                             aug_op=op[:-1] if op.endswith("=") else op)
        if t == "update_expression":
            kids = self.named(n)
            return ir.Assign([self.lval(kids[0])], ir.Const(1, L), L, aug_op="+") if kids else None
        return ir.ExprStmt(self.expr(n), L)

    def cond(self, n):
        if n is None:
            return ir.Const(True)
        if n.type == "parenthesized_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(True)
        return self.expr(n)

    def lval(self, n):
        if n is None:
            return ir.Opaque([], "lval")
        t = n.type
        L = self.loc(n)
        if t == "variable_name":
            return ir.Name(self.text(n).lstrip("$"), L)
        if t in ("member_access_expression", "nullsafe_member_access_expression"):
            return ir.Attr(self.expr(self.f(n, "object")), self.text(self.f(n, "name")).lstrip("$"), L)
        if t == "subscript_expression":
            kids = self.named(n)
            obj = self.expr(kids[0]) if kids else ir.Const(None)
            idx = self.expr(kids[1]) if len(kids) > 1 else None
            return ir.Index(obj, idx, L)
        if t in ("list_literal", "array_creation_expression"):
            els = []
            for el in self.named(n):
                ks = self.named(el) if el.type == "array_element_initializer" else [el]
                if ks:
                    els.append(self.lval(ks[-1]))
            return ir.ListLit(els, L)
        if t == "scoped_property_access_expression":
            return ir.Attr(self.expr(self.f(n, "scope")), self.text(self.f(n, "name")).lstrip("$"), L)
        return ir.Opaque([], "lval", L)

    # ------------------------------------------------------------------ declarations
    def params(self, n):
        out = []
        promoted = []
        for p in self.named(self.f(n, "parameters")):
            if p.type in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                nm = self.text(self.f(p, "name")).lstrip("$")
                ty = self.f(p, "type")
                d = self.f(p, "default_value")
                name = ("*" + nm) if p.type == "variadic_parameter" else nm
                out.append(ir.Param(name, _qn(self.text(ty)).lstrip("?") if ty is not None else None,
                                    default=self.expr(d) if d is not None else None))
                if p.type == "property_promotion_parameter":
                    promoted.append(nm)
        return out, promoted

    def function(self, n, name, cls=None):
        params, promoted = self.params(n)
        body = self.f(n, "body")
        if body is not None and body.type != "compound_statement":
            stmts = [ir.Return(self.expr(body), self.loc(body))]
        else:
            stmts = self.block(body)
        for nm in promoted:
            stmts.insert(0, ir.Assign([ir.Attr(ir.Name("this"), nm)], ir.Name(nm), self.loc(n)))
        base = cls or (self.ns or self.mod.path)
        fn = ir.Function(name=name, qualname=f"{base}.{name}", params=params, body=stmts, file=self.path,
                         lang="php", loc=self.loc(n), cls=cls,
                         is_static=any(c.type == "static_modifier" for c in n.children))
        self.mod.functions.append(fn)
        return fn

    def class_decl(self, n):
        name = self.text(self.f(n, "name")) or f"Anon{self.anon}"
        qn = f"{self.ns}.{name}" if self.ns else name
        bases = []
        for c in self.named(n):
            if c.type in ("base_clause", "class_interface_clause"):
                for k in self.named(c):
                    bases.append(self.resolve(self.text(k)))
        ci = ir.ClassInfo(name=name, qualname=qn, bases=bases, file=self.path, loc=self.loc(n))
        self.mod.classes[qn] = ci
        self.mod.imports.setdefault(name, qn)
        self.cls_stack.append(qn)
        for m in self.named(self.f(n, "body")):
            if m.type == "method_declaration":
                nm = self.text(self.f(m, "name"))
                fn = self.function(m, nm, cls=qn)
                ci.methods.setdefault(nm, []).append(fn)
            elif m.type == "property_declaration":
                ty = None
                for k in self.named(m):
                    if k.type.endswith("type"):
                        ty = _qn(self.text(k)).lstrip("?")
                    if k.type == "property_element":
                        nmn = self.f(k, "name") or (self.named(k)[0] if self.named(k) else None)
                        pn = self.text(nmn).lstrip("$") if nmn is not None else "?"
                        ci.fields[pn] = ty
                        dv = self.f(k, "default_value")
                        if dv is None:
                            ks = [x for x in self.named(k) if x is not nmn]
                            dv = ks[-1] if ks else None
                        if dv is not None:
                            ci.field_inits[pn] = self.expr(dv)
        self.cls_stack.pop()
        return ci

    def resolve(self, name):
        q = _qn(name)
        if "." not in q:
            return self.mod.imports.get(q, f"{self.ns}.{q}" if self.ns else q)
        first, _, rest = q.partition(".")
        if first in self.mod.imports:
            return self.mod.imports[first] + "." + rest
        return q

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

    def strparts(self, n):
        parts = []
        for c in n.named_children:
            if c.type in ("string_content", "string_value", "heredoc_body", "nowdoc_body"):
                if c.type in ("heredoc_body",):
                    parts.extend(self.strparts(c))
                else:
                    parts.append(ir.Const(self.text(c), self.loc(c)))
            elif c.type == "escape_sequence":
                parts.append(ir.Const(unescape(self.text(c)), self.loc(c)))
            elif c.type in ("heredoc_start", "heredoc_end", "nowdoc_string"):
                continue
            else:
                parts.append(self.expr(c))
        return parts

    def _expr(self, n):
        t = n.type
        L = self.loc(n)
        if t == "variable_name":
            return ir.Name(self.text(n).lstrip("$"), L)
        if t in ("name", "qualified_name"):
            txt = self.text(n)
            if txt.lower() in ("true", "false"):
                return ir.Const(txt.lower() == "true", L)
            if txt.lower() == "null":
                return ir.Const(None, L)
            return ir.Name(_qn(txt), L)
        if t == "string":
            parts = self.strparts(n)
            raw = self.text(n)
            if raw.startswith("'"):
                return ir.Const("".join(str(p.value) for p in parts if isinstance(p, ir.Const)).replace(
                    "\\'", "'").replace("\\\\", "\\"), L)
            if all(isinstance(p, ir.Const) for p in parts):
                return ir.Const("".join(str(p.value) for p in parts), L)
            return ir.Concat(parts, L)
        if t in ("encapsed_string", "heredoc", "nowdoc"):
            parts = self.strparts(n)
            if all(isinstance(p, ir.Const) for p in parts):
                return ir.Const("".join(str(p.value) for p in parts), L)
            return ir.Concat(parts, L)
        if t == "integer":
            try:
                return ir.Const(int(self.text(n).replace("_", ""), 0), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "float":
            try:
                return ir.Const(float(self.text(n).replace("_", "")), L)
            except ValueError:
                return ir.Const(None, L)
        if t == "boolean":
            return ir.Const(self.text(n).lower() == "true", L)
        if t == "null":
            return ir.Const(None, L)
        if t in ("member_access_expression", "nullsafe_member_access_expression"):
            return ir.Attr(self.expr(self.f(n, "object")), self.text(self.f(n, "name")).lstrip("$"), L)
        if t == "scoped_property_access_expression":
            return ir.Attr(self.scope(self.f(n, "scope")), self.text(self.f(n, "name")).lstrip("$"), L)
        if t == "class_constant_access_expression":
            kids = self.named(n)
            if len(kids) >= 2:
                return ir.Attr(self.scope(kids[0]), self.text(kids[1]), L)
            return ir.Opaque([], t, L)
        if t == "subscript_expression":
            kids = self.named(n)
            obj = self.expr(kids[0]) if kids else ir.Const(None)
            idx = self.expr(kids[1]) if len(kids) > 1 else None
            return ir.Index(obj, idx, L)
        if t == "function_call_expression":
            fn = self.f(n, "function")
            args = self.args(self.f(n, "arguments"))
            if fn is not None and fn.type in ("name", "qualified_name"):
                nm = _qn(self.text(fn))
                return ir.Call(ir.Name(nm.rsplit(".", 1)[-1] if nm.startswith("") else nm, L), args, {}, L)
            if fn is not None and fn.type == "variable_name":
                return ir.Call(ir.Name("$dynamic_call", L), [self.expr(fn)] + args, {}, L)
            return ir.Call(self.expr(fn), args, {}, L)
        if t in ("member_call_expression", "nullsafe_member_call_expression"):
            obj = self.expr(self.f(n, "object"))
            name = self.f(n, "name")
            args = self.args(self.f(n, "arguments"))
            if name is not None and name.type == "variable_name":
                return ir.Call(ir.Name("$dynamic_call", L), [self.expr(name)] + args, {}, L)
            return ir.Call(ir.Attr(obj, self.text(name), L), args, {}, L)
        if t == "scoped_call_expression":
            return ir.Call(ir.Attr(self.scope(self.f(n, "scope")), self.text(self.f(n, "name")), L),
                           self.args(self.f(n, "arguments")), {}, L)
        if t == "object_creation_expression":
            tn = None
            args = []
            for k in self.named(n):
                if k.type in ("name", "qualified_name") and tn is None:
                    tn = self.resolve(self.text(k))
                elif k.type == "arguments":
                    args = self.args(k)
            tn = tn or "object"
            return ir.Call(ir.Name(tn.rsplit(".", 1)[-1], L), args, {}, L, new=True, type_name=tn)
        if t == "binary_expression":
            op = self.text(self.f(n, "operator")).lower()
            left = self.expr(self.f(n, "left"))
            right = self.expr(self.f(n, "right"))
            if op in ("&&", "and", "||", "or", "xor"):
                return ir.BoolOp("and" if op in ("&&", "and") else "or", [left, right], L)
            if op == "??":
                return ir.Cond(ir.Opaque([], "isset", L), left, right, L)
            if op in _CMP:
                return ir.Compare({"<>": "!="}.get(op, op), left, right, L)
            if op == "instanceof":
                return ir.Opaque([], "instanceof", L)
            return ir.BinOp(op, left, right, L)
        if t == "unary_op_expression":
            kids = self.named(n)
            op = self.text(n)[:1]
            arg = self.expr(kids[0]) if kids else ir.Const(None)
            if op == "!":
                return ir.Not(arg, L)
            if op == "@":
                return arg
            return ir.UnaryOp(op, arg, L)
        if t == "cast_expression":
            ty = self.f(n, "type")
            val = self.f(n, "value")
            tt = self.text(ty).strip("() ").lower() if ty is not None else ""
            if tt in _CASTS:
                return ir.Call(ir.Name(_CASTS[tt], L), [self.expr(val)], {}, L)
            return self.expr(val)
        if t == "conditional_expression":
            body = self.f(n, "body")
            cond = self.expr(self.f(n, "condition"))
            return ir.Cond(cond, self.expr(body) if body is not None else cond, self.expr(self.f(n, "alternative")), L)
        if t in ("parenthesized_expression", "reference_modifier", "error_suppression_expression"):
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t in ("assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"):
            return self.expr(self.f(n, "right"))
        if t == "array_creation_expression":
            keys, vals, plain = [], [], []
            keyed = False
            for el in self.named(n):
                if el.type != "array_element_initializer":
                    continue
                ks = self.named(el)
                if len(ks) == 2:
                    keyed = True
                    keys.append(self.expr(ks[0]))
                    vals.append(self.expr(ks[1]))
                elif ks:
                    keys.append(ir.Const(len(plain)))
                    v = self.expr(ks[0])
                    vals.append(v)
                    plain.append(v)
            if keyed:
                return ir.DictLit(keys, vals, L)
            return ir.ListLit(plain, L)
        if t in ("include_expression", "include_once_expression", "require_expression", "require_once_expression"):
            kids = self.named(n)
            return ir.Call(ir.Name("include", L), [self.expr(kids[0])] if kids else [], {}, L)
        if t == "print_intrinsic":
            kids = self.named(n)
            return ir.Call(ir.Name("print", L), [self.expr(kids[0])] if kids else [], {}, L)
        if t == "exit_statement":
            kids = self.named(n)
            return ir.Call(ir.Name("exit", L), [self.expr(kids[0])] if kids else [], {}, L)
        if t == "shell_command_expression":
            return ir.Call(ir.Name("shell_exec", L), [ir.Concat(self.strparts(n), L)], {}, L)
        if t in ("anonymous_function", "arrow_function", "anonymous_function_creation_expression"):
            self.anon += 1
            fn = self.function(n, f"<closure{self.anon}>", cls=self.cls_stack[-1] if self.cls_stack else None)
            return ir.Lambda(fn, L)
        if t == "throw_expression":
            return ir.Opaque([], "throw", L)
        if t == "update_expression":
            kids = self.named(n)
            return self.expr(kids[0]) if kids else ir.Const(None, L)
        if t == "match_expression":
            return self.opaque(n)
        return self.opaque(n)

    def scope(self, n):
        if n is None:
            return ir.Const(None)
        txt = self.text(n)
        if txt in ("self", "static") and self.cls_stack:
            return ir.Name(self.cls_stack[-1].rsplit(".", 1)[-1], self.loc(n))
        if txt == "parent":
            return ir.Name("parent", self.loc(n))
        if n.type in ("name", "qualified_name"):
            q = self.resolve(txt)
            return ir.Name(q.rsplit(".", 1)[-1] if q in self.mod.imports.values() or q.startswith(self.ns) else q,
                           self.loc(n))
        return self.expr(n)

    def args(self, n):
        if n is None:
            return []
        out = []
        for a in self.named(n):
            if a.type == "argument":
                ks = [k for k in self.named(a) if k.type != "name" or len(self.named(a)) == 1]
                if ks:
                    out.append(self.expr(ks[-1]))
            elif a.type == "variadic_placeholder":
                continue
            else:
                out.append(self.expr(a))
        return out
