"""The taint interpreter.

Abstract interpretation over the IR, one function activation at a time:

* intra-procedural, flow-sensitive: an environment maps variables / access paths to
  :class:`~corvex_sast.analysis.values.AV`; branches are joined, constant conditions
  prune dead branches, guards refine values (``if '..' in p: return`` sanitizes ``p``);
* containers are modelled element-wise when indexes / keys are constant;
* inter-procedural via **summaries**: a callee is analysed once per argument *shape*
  with placeholder taint on its tainted parameters; the summary's return value and
  the sinks its parameters reach are re-mapped onto each call site's real taint;
* framework entry points (routes, servlets, controllers) get tainted parameters from
  the language spec.

Findings are recorded once per (kind, file, line, column).
"""
from __future__ import annotations

import fnmatch
import re
import time
from dataclasses import dataclass, field

from .. import ir
from ..rules.catalog import meta
from . import consteval as CE
from .values import AV, CLEAN, UNKNOWN, Step, Taint, join, join_all, tainted, union_scalar

PARAM = "param"

LIST_TYPES = re.compile(r"(?:^|\.)(?:Array)?List\b|LinkedList|Vector|Deque|Queue|Stack|ArrayDeque|\bSet\b|HashSet|"
                        r"TreeSet|Collection|IList|ICollection", re.I)
MAP_TYPES = re.compile(r"Map\b|HashMap|Hashtable|TreeMap|Dictionary|IDictionary|ConcurrentHashMap", re.I)
BUILDER_TYPES = re.compile(r"StringBuilder|StringBuffer|StringWriter|bytes\.Buffer|strings\.Builder", re.I)

APPEND = {"append", "add", "push", "addLast", "offer", "offerLast", "Add", "Enqueue", "Push", "push_back"}
PREPEND = {"unshift", "addFirst", "offerFirst", "push_front"}
EXTEND = {"extend", "addAll", "AddRange"}
POP_LAST = {"pop", "removeLast", "pollLast", "Pop"}
POP_FIRST = {"shift", "removeFirst", "poll", "pollFirst", "Dequeue", "remove"}
LIST_GET = {"get", "elementAt", "ElementAt", "getFirst", "getLast", "peek", "peekFirst", "peekLast", "first",
            "last", "at"}
MAP_PUT = {"put", "set", "setdefault", "putIfAbsent", "Add", "setProperty", "TryAdd"}
MAP_GET = {"get", "getOrDefault", "getProperty", "GetValueOrDefault"}
MUTATORS = APPEND | PREPEND | EXTEND | {"insert", "put", "putAll", "update", "write", "writeln", "print",
                                        "println", "Write", "WriteLine", "setdefault", "Append", "AppendLine",
                                        "Insert", "appendChild", "set", "setProperty"}
FLUENT = {"append", "insert", "Append", "AppendLine", "Insert", "replace", "reverse", "setLength"}

DOTDOT = ("..", "../", "..\\", "/..", "..%2f", "%2e%2e")
QUOTES = ("'", '"')
KNOWN_PROPAGATORS = {
    "tostring", "trim", "strip", "lstrip", "rstrip", "lower", "upper", "tolowercase", "touppercase", "replace",
    "replaceall", "substring", "substr", "slice", "split", "join", "concat", "format", "decode", "encode",
    "unquote", "unquote_plus", "urldecode", "rawurldecode", "base64_decode", "b64decode", "b64encode",
    "getbytes", "tochararray", "valueof", "get", "getlist", "getall", "getparameter", "getvalue", "nextelement",
    "next", "readline", "read", "trimspace", "sprintf", "sprint", "sprintf", "string", "str", "loads", "parse",
    "items", "values", "keys", "first", "last", "pop", "shift", "append", "add", "put", "set", "push", "copy",
    "clone", "strval", "trimstart", "trimend", "padstart", "padend", "repeat", "normalize", "casefold",
    "capitalize", "title", "expandtabs", "zfill", "center", "ljust", "rjust", "partition", "rpartition",
    "splitlines", "rsplit", "fields", "tolower", "toupper", "tolowerinvariant", "toupperinvariant", "unescape",
    "querystring", "query", "form", "param", "params", "header", "headers", "cookie", "cookies", "body", "json",
    "input", "formvalue", "postformvalue", "getheader", "urlvalues", "path", "url", "uri", "filename",
    "getname", "getqueryparameter", "getoriginalfilename", "text", "content", "data", "arg", "args", "getstring",
    "trim_end", "trim_start", "strtolower", "strtoupper", "ucfirst", "lcfirst", "substr_replace", "str_replace",
    "implode", "explode", "sprintf", "vsprintf", "number_format", "urlencode", "rawurlencode", "stripslashes",
    "nl2br", "html_entity_decode", "join_path", "join", "resolve", "normpath", "abspath", "realpath",
    "dirname", "basename", "combine", "of", "tolist", "toarray", "aslist", "stream", "collect", "map",
}
CLEAN_RESULT_KINDS = {"sqli", "nosqli", "xpathi", "ldapi", "pathtraver", "cmdi", "loginj", "trustbound", "xxe",
                      "weakrand", "ssti", "fileinclusion"}
QUOTE_SAFE = ("xpathi", "sqli")


def _quoted_literal_safe(v, kind):
    """A value that starts and ends with a quote and has none inside is a plain string literal."""
    if kind != "codeinj":
        return False
    s = v.sanitized if v.taint else v._contained_sanitized()
    return any({"q:start" + q, "q:end" + q, "q:inner" + q} <= s for q in QUOTES)


@dataclass
class RawFinding:
    kind: str
    lang: str
    file: str
    line: int
    col: int
    end_line: int
    trace: list
    source: str
    sink: str
    confidence: str
    severity: str
    message: str
    taint_kinds: frozenset = frozenset()


@dataclass
class Deferred:
    """A sink reached by a summarised function's parameter (placeholder taint)."""
    param: int
    kind: str
    lang: str
    file: str
    line: int
    col: int
    end_line: int
    accepts: tuple
    sink: str
    steps: tuple
    confidence: str


@dataclass
class Summary:
    ret: AV
    deferred: list
    mutated: dict = field(default_factory=dict)   # param index -> AV written into the argument


class _Loop:
    __slots__ = ("breaks", "continues")

    def __init__(self):
        self.breaks = []
        self.continues = []


class Ctx:
    __slots__ = ("func", "module", "spec", "lang", "depth", "returns", "deferred", "loops", "stmts",
                 "self_typ", "summarizing", "stack")

    def __init__(self, func, module, spec, depth=0, summarizing=False, stack=()):
        self.func = func
        self.module = module
        self.spec = spec
        self.lang = module.lang
        self.depth = depth
        self.returns = []
        self.deferred = []
        self.loops = []
        self.stmts = 0
        self.self_typ = func.cls if func is not None else None
        self.summarizing = summarizing
        self.stack = stack


class Budget(Exception):
    pass


class _ExactSpec:
    """A view of a LangSpec that ignores matches made only through wildcard (``*.m``) or
    receiver-name (``$db.m``) patterns."""
    __slots__ = ("_spec",)

    def __init__(self, spec):
        self._spec = spec

    def __getattr__(self, name):
        return getattr(self._spec, name)

    def find(self, cat, method, cands):
        out = []
        for it in self._spec.find(cat, method, cands):
            exact = [p for p in it.pats.raw if not p.startswith(("*", "$"))]
            if exact and any(fnmatch.fnmatchcase(c, p) for p in exact for c in cands if c):
                out.append(it)
        return out


class CallSite:
    __slots__ = ("call", "method", "cands", "args", "kwargs", "recv", "recv_path", "recv_expr", "ctx",
                 "interp", "qual", "loc", "arg_exprs", "kw_exprs", "env")

    def __init__(self, **kw):
        for k in CallSite.__slots__:
            setattr(self, k, kw.get(k))

    @property
    def lang(self):
        return self.ctx.lang

    def arg(self, i):
        return self.args[i] if i < len(self.args) else None


class Interp:
    def __init__(self, project, specs: dict, max_depth: int = 6, stmt_budget: int = 60000,
                 time_budget_s: float = 20.0, sources=("remote", "weakrand")):
        self.project = project
        self.specs = specs
        self.max_depth = max_depth
        self.stmt_budget = stmt_budget
        self.time_budget_s = time_budget_s
        self.findings: dict = {}
        self.memo: dict = {}
        self.in_progress: set = set()
        self.errors: list = []
        self._deadline = None
        self.funcs_analyzed = 0
        self.accept_local = "local" in tuple(sources or ())
        self._ctx = None
        self._value_expr = None

    # ================================================================== driver
    def run(self):
        for m in self.project.modules:
            if m.toplevel is None or m.lang not in self.specs:
                continue
            try:
                env = self._run_toplevel(m)
                self.project.globals[m.name] = env or {}
            except Budget:
                self.errors.append(f"{m.path}: analysis budget exceeded (module scope)")
            except RecursionError:
                self.errors.append(f"{m.path}: recursion limit (module scope)")
        for m in self.project.modules:
            if m.lang not in self.specs:
                continue
            for f in m.functions:
                self.analyze_entry(f, m)

    def _run_toplevel(self, m):
        spec = self.specs[m.lang]
        ctx = Ctx(m.toplevel, m, spec)
        self._deadline = time.monotonic() + self.time_budget_s
        env = self.exec_block(m.toplevel.body, {}, ctx)
        return env

    def analyze_entry(self, f: ir.Function, m: ir.Module):
        spec = self.specs[m.lang]
        ctx = Ctx(f, m, spec)
        self._deadline = time.monotonic() + self.time_budget_s
        env = {}
        src = spec.entry_params(self, f, m) if spec.entry_params else {}
        for i, p in enumerate(f.params):
            if p.name in src:
                t = src[p.name]
                env[p.name] = tainted(t).replace(typ=p.type or spec.entry_typ)
            else:
                env[p.name] = AV(typ=self.resolve_type(p.type, m) if p.type else None)
        if f.cls and m.lang != "python":
            env.setdefault("this", AV(typ=f.cls))
        try:
            self.funcs_analyzed += 1
            self.exec_block(f.body, env, ctx)
        except Budget:
            self.errors.append(f"{m.path}:{f.loc.line} {f.name}: analysis budget exceeded")
        except RecursionError:
            self.errors.append(f"{m.path}:{f.loc.line} {f.name}: recursion limit")
        if spec.route_return_xss and spec.route_return_xss(f, m):
            for rv, loc in ctx.returns:
                body = _response_body(rv)
                if body is not None:
                    self.sink(body, "xss", loc, ctx, "HTTP response body (route return value)")

    # ============================================================= statements
    def tick(self, ctx):
        ctx.stmts += 1
        if ctx.stmts > self.stmt_budget or (ctx.stmts & 255 == 0 and self._deadline and
                                            time.monotonic() > self._deadline):
            raise Budget()

    def exec_block(self, stmts, env, ctx):
        for s in stmts:
            if env is None:
                return None
            env = self.exec_stmt(s, env, ctx)
        return env

    def exec_stmt(self, s, env, ctx):
        self.tick(ctx)
        t = type(s)
        if t is ir.Assign:
            env2 = self.exec_assign(s, env, ctx)
            if env2 is not None:
                for tg in s.targets:
                    if type(tg) is ir.Name and _SECURITY_NAME.search(tg.id) and tg.id in env2:
                        self._weak_secret(env2[tg.id], s.loc, ctx, f"'{tg.id}'")
            if ctx.lang == "python" and not s.aug_op:
                self._hardcoded_signing_key(s, ctx)
            return env2
        if t is ir.ExprStmt:
            self.eval(s.expr, env, ctx)
            return env
        if t is ir.If:
            return self.exec_if(s, env, ctx)
        if t is ir.Return:
            v = self.eval(s.value, env, ctx) if s.value is not None else CLEAN
            ctx.returns.append((v, s.loc))
            if ctx.func is not None and _SECURITY_NAME.search(ctx.func.name or ""):
                self._weak_secret(v, s.loc, ctx, f"the value returned by {ctx.func.name}()")
            return None
        if t is ir.Raise:
            if s.value is not None:
                self.eval(s.value, env, ctx)
            return None
        if t is ir.Loop:
            return self.exec_loop(s, env, ctx)
        if t is ir.Try:
            return self.exec_try(s, env, ctx)
        if t is ir.Switch:
            return self.exec_switch(s, env, ctx)
        if t is ir.Block:
            return self.exec_block(s.body, env, ctx)
        if t is ir.Break:
            if ctx.loops:
                ctx.loops[-1].breaks.append(env)
            return None
        if t is ir.Continue:
            if ctx.loops:
                ctx.loops[-1].continues.append(env)
            return None
        return env

    def exec_assign(self, s, env, ctx):
        if s.aug_op:
            tgt = s.targets[0]
            old = self.eval(tgt, env, ctx)
            new = self.eval(s.value, env, ctx)
            val = self.binop(s.aug_op, old, new, ctx, s.loc)
        else:
            val = self.eval(s.value, env, ctx)
        if s.decl_type and not val.typ:
            val = val.replace(typ=self.resolve_type(s.decl_type, ctx.module))
            if val.items is None and val.fields is None and not val.tainted:
                val = self.shape_for_type(val, val.typ)
        env = dict(env)
        self._value_expr = s.value
        for tgt in s.targets:
            self.assign(tgt, val, env, ctx, s.loc)
        self._value_expr = None
        return env

    def assign(self, tgt, val, env, ctx, loc):
        t = type(tgt)
        if t is ir.Name:
            if val.tainted:
                val = val.with_step(ctx.module.path, loc.line, f"assigned to {tgt.id}")
            env[tgt.id] = val
            return
        if t is ir.ListLit:
            n = len(tgt.elts)
            if val.items is not None and len(val.items) == n:
                parts = list(val.items)
            elif val.has_const() and isinstance(val.const, (tuple, list)) and len(val.const) == n:
                parts = [AV(const=c) for c in val.const]
            else:
                flat = val.flatten() if (val.items is not None or val.fields is not None or val.elem) else val
                el = val.elem if val.elem is not None else flat
                parts = [el.replace(const=UNKNOWN, items=None, fields=None)] * n
            for e, p in zip(tgt.elts, parts):
                self.assign(e, p, env, ctx, loc)
            return
        if t is ir.Attr:
            path = self.path(tgt)
            self.check_store(tgt, val, env, ctx, loc)
            if path:
                env[path] = val
                base = self.path(tgt.obj)
                if base and base in env:
                    b = env[base]
                    if b.fields is not None:
                        f = dict(b.fields)
                        f[tgt.name] = val
                        env[base] = b.replace(fields=f)
                    elif val.tainted and ctx.lang != "python":
                        env[base] = b.replace(flags=b.flags)
            return
        if t is ir.Index:
            self.check_store(tgt, val, env, ctx, loc)
            base = self.path(tgt.obj)
            if not base:
                self.eval(tgt.obj, env, ctx)
                return
            cont = self.lookup(base, tgt.obj, env, ctx)
            key = self.eval(tgt.index, env, ctx) if tgt.index is not None else CLEAN
            env[base] = self.container_store(cont, key, val)
            ip = self.path(tgt)
            if ip is not None:
                env[ip] = val
            # a later write through a different key invalidates cached element paths
            for k in [k for k in env if k.startswith(base + "[") and k != ip]:
                if tgt.index is None or type(tgt.index) is not ir.Const:
                    del env[k]
            return
        # anything else: evaluate for side effects
        self.eval(tgt, env, ctx)

    def container_store(self, cont: AV, key: AV, val: AV) -> AV:
        if cont.fields is not None and key.has_const() and _hashable(key.const):
            f = dict(cont.fields)
            f[key.const] = val
            return cont.replace(fields=f)
        if cont.items is not None and key.has_const() and isinstance(key.const, int) and \
                -len(cont.items) <= key.const < len(cont.items):
            items = list(cont.items)
            items[key.const] = val
            return cont.replace(items=tuple(items))
        el = join(cont.elem, val.flatten())
        if key.tainted:
            el = join(el, key.flatten())
        return cont.replace(elem=el)

    def check_store(self, tgt, val, env, ctx, loc):
        if ctx.spec.store_checks and type(tgt) is ir.Attr:
            for sc in ctx.spec.store_checks:
                if sc.attr == tgt.name:
                    try:
                        msg = sc.fn(self._value_expr, tgt)
                    except Exception:
                        msg = None
                    if msg and sc.pats.match(self.target_cands(tgt.obj, env, ctx)):
                        self.report_structural(sc.vuln, loc, ctx, msg, sc.confidence)
        stores = ctx.spec.stores
        if not stores:
            return
        if type(tgt) is ir.Attr:
            attr = tgt.name
            base_expr = tgt.obj
        else:
            attr = None
            base_expr = tgt.obj
        cands = self.target_cands(base_expr, env, ctx)
        if attr is None and getattr(tgt, "index", None) is not None:
            k = self.eval(tgt.index, env, ctx)
            if k.tainted:
                val = union_scalar([val.flatten(), k.flatten()])
        for st in stores:
            if st.attr is not None and st.attr != attr:
                continue
            if st.attr is None and attr is not None:
                continue
            if st.pats.match(cands):
                self.sink(val, st.vuln, loc, ctx, st.desc or f"assignment to {'.'.join(cands[:1])}",
                          accepts=st.accepts, confidence=st.confidence)

    def target_cands(self, expr, env, ctx):
        out = []
        q = self.qualify(expr, env, ctx)
        if q:
            out.append(q)
        p = self.path(expr)
        if p:
            out.append(p)
            out.append("$" + p.rsplit(".", 1)[-1].lower())
        v = None
        try:
            v = self.eval(expr, env, ctx)
        except Budget:
            raise
        except Exception:
            v = None
        if v is not None and v.typ:
            out.append(v.typ)
            out.append(_simple(v.typ))
        if type(expr) is ir.Call:
            f = expr.func
            if type(f) is ir.Attr:
                out.append("*." + f.name + "()")
        return out or ["?"]

    def exec_if(self, s, env, ctx):
        cv = self.eval(s.test, env, ctx)
        tv = CE.truthy(cv.const, ctx.lang) if cv.has_const() else UNKNOWN
        if tv is True:
            return self.exec_block(s.body, self.refine(env, s.test, True, ctx), ctx)
        if tv is False:
            return self.exec_block(s.orelse, self.refine(env, s.test, False, ctx), ctx)
        e1 = self.exec_block(s.body, self.refine(env, s.test, True, ctx), ctx)
        e2 = self.exec_block(s.orelse, self.refine(env, s.test, False, ctx), ctx)
        return join_env(e1, e2)

    def exec_loop(self, s, env, ctx):
        lp = _Loop()
        ctx.loops.append(lp)
        try:
            if s.init:
                env = self.exec_block(s.init, env, ctx)
                if env is None:
                    return None
            elem = None
            if s.iter is not None:
                it = self.eval(s.iter, env, ctx)
                elem = self.iter_elem(it)
            exits = []
            cur = env
            for _ in range(2):
                if cur is None:
                    break
                body_env = dict(cur)
                if s.test is not None:
                    tv = self.eval(s.test, body_env, ctx)
                    if tv.has_const() and CE.truthy(tv.const, ctx.lang) is False:
                        exits.append(cur)
                        cur = None
                        break
                    body_env = self.refine(body_env, s.test, True, ctx)
                    exits.append(self.refine(cur, s.test, False, ctx))
                else:
                    exits.append(cur)
                if s.target is not None and elem is not None:
                    self.assign(s.target, elem, body_env, ctx, s.loc)
                out = self.exec_block(s.body, body_env, ctx)
                if s.update and out is not None:
                    out = self.exec_block(s.update, out, ctx)
                cont = [e for e in lp.continues if e is not None]
                lp.continues = []
                out = join_env(out, *cont) if cont else out
                cur = join_env(cur, out) if out is not None else cur
            if cur is not None:
                exits.append(cur)
            exits.extend(e for e in lp.breaks if e is not None)
            res = join_env(*exits) if exits else None
            if s.orelse and res is not None:
                res = self.exec_block(s.orelse, res, ctx)
            return res
        finally:
            ctx.loops.pop()

    def iter_elem(self, it: AV) -> AV:
        if it.items is not None:
            vals = list(it.items)
            if it.elem is not None:
                vals.append(it.elem)
            if not vals:
                return CLEAN
            return join_all(vals)
        if it.fields is not None:
            # iterating a dict yields keys; keys of a request-derived map are attacker data
            keys = [AV(const=k) for k in it.fields]
            return join_all(keys + ([it.elem.flatten()] if it.elem is not None else [])) if keys or it.elem else CLEAN
        if it.has_const() and isinstance(it.const, (str, list, tuple)):
            vs = [AV(const=c) for c in it.const][:32]
            return join_all(vs) if vs else CLEAN
        if it.elem is not None:
            return join(it.elem, union_scalar([it]).replace(typ=None))
        return union_scalar([it]).replace(typ=_elem_type(it.typ))

    def exec_try(self, s, env, ctx):
        start = env
        if s.resources:
            env = self.exec_block(s.resources, env, ctx)
            if env is None:
                return None
        body_out = self.exec_block(s.body, env, ctx)
        if body_out is not None and s.orelse:
            body_out = self.exec_block(s.orelse, body_out, ctx)
        outs = [body_out]
        hstart = join_env(start, env, body_out)
        for name, hbody in s.handlers:
            he = dict(hstart) if hstart is not None else dict(start)
            if name:
                he[name] = AV(typ="Exception")
            outs.append(self.exec_block(hbody, he, ctx))
        res = join_env(*outs)
        if s.finalbody:
            fin_in = res if res is not None else hstart
            fin = self.exec_block(s.finalbody, dict(fin_in) if fin_in is not None else {}, ctx)
            if res is None:
                return None
            return fin
        return res

    def exec_switch(self, s, env, ctx):
        subj = self.eval(s.subject, env, ctx)
        cases = s.cases
        if subj.has_const():
            # find the first matching case; fall through until a body ends in break / dead
            start = None
            default_i = None
            for i, (pats, guard, body) in enumerate(cases):
                if pats is None:
                    if default_i is None:
                        default_i = i
                    continue
                vals = [self.eval(p, env, ctx) for p in pats]
                if all(v.has_const() for v in vals):
                    if any(CE.compare("==", subj.const, v.const) is True for v in vals):
                        if guard is None:
                            start = i
                            break
                else:
                    start = None
                    default_i = None
                    break
            else:
                pass
            if start is None and default_i is not None:
                start = default_i
            if start is not None:
                return self._run_cases_from(s, start, env, ctx)
            if start is None and default_i is None and all(p is not None for p, _, _ in cases):
                # no case matches a constant subject -> nothing executes
                if all(all(self.eval(p, env, ctx).has_const() for p in pats) for pats, _, _ in cases):
                    return env
        outs = []
        has_default = any(p is None for p, _, _ in cases)
        for i in range(len(cases)):
            outs.append(self._run_cases_from(s, i, env, ctx))
        if not has_default:
            outs.append(env)
        return join_env(*outs)

    def _run_cases_from(self, s, i, env, ctx):
        lp = _Loop()
        ctx.loops.append(lp)
        try:
            cur = env
            for j in range(i, len(s.cases)):
                pats, guard, body = s.cases[j]
                cur = self.exec_block(body, dict(cur), ctx)
                if cur is None or not s.fallthrough:
                    break
            outs = [cur] + [e for e in lp.breaks if e is not None]
            return join_env(*outs)
        finally:
            ctx.loops.pop()

    # ============================================================= refinement
    def refine(self, env, test, truth: bool, ctx):
        if env is None:
            return None
        self._ctx = ctx
        t = type(test)
        if t is ir.Not:
            return self.refine(env, test.operand, not truth, ctx)
        if t is ir.BoolOp:
            if (test.op == "and" and truth) or (test.op == "or" and not truth):
                for v in test.values:
                    env = self.refine(env, v, truth, ctx)
                return env
            # `a == 'x' or a == 'y'` (true) / `not (...) and not (...)` (false): each alternative alone
            alts = [self.refine(env, v, truth, ctx) for v in test.values]
            return join_env(*alts) if alts else env
        if t is ir.Compare and test.op in ("==", "===", "!=", "!==") and type(test.left) is ir.Call:
            env = self._refine_transformed_eq(env, test, truth, ctx)
        if t is ir.UnaryOp and test.op == "!":
            return self.refine(env, test.operand, not truth, ctx)
        if t is ir.Compare:
            return self._refine_compare(env, test, truth, ctx)
        if t is ir.Call:
            return self._refine_call(env, test, truth, ctx)
        return env

    _CASE_FNS = {"lower", "upper", "strip", "toLowerCase", "toUpperCase", "trim", "ToLower", "ToUpper", "Trim",
                 "strtolower", "strtoupper", "casefold", "ToLowerInvariant", "ToUpperInvariant", "TrimSpace",
                 "ToLower", "toLowerCase"}

    def _refine_transformed_eq(self, env, test, truth, ctx):
        """`strtolower($ext) == 'jpg'` / `ext.lower() == "png"`: equality with a constant after a
        case / whitespace transform still pins the original value to a safe literal."""
        eq = truth if test.op in ("==", "===") else not truth
        if not eq:
            return env
        call = test.left
        rv = self.eval(test.right, env, ctx)
        if not (rv.has_const() and isinstance(rv.const, str)):
            return env
        f = call.func
        name = f.name if type(f) is ir.Attr else (f.id if type(f) is ir.Name else "")
        if name not in self._CASE_FNS:
            return env
        inner = f.obj if type(f) is ir.Attr and name not in ("strtolower", "strtoupper") else \
            (call.args[0] if call.args else None)
        if inner is None and type(f) is ir.Attr and f.name in ("ToLower", "TrimSpace") and call.args:
            inner = call.args[0]
        if inner is not None and self.path(inner):
            return self._set(env, inner, lambda v: v.sanitize(("*",)))
        return env

    def _set(self, env, expr, fn, ctx=None):
        p = self.path(expr)
        if not p:
            return env
        cur = env.get(p)
        if cur is None and type(expr) is ir.Index and self._ctx is not None:
            cur = self.eval(expr, env, self._ctx)
        if cur is None:
            return env
        env = dict(env)
        env[p] = fn(cur)
        return env

    def _refine_compare(self, env, test, truth, ctx):
        op = test.op
        L, R = test.left, test.right
        if op in ("in", "notin"):
            pos = truth if op == "in" else not truth
            lv = self.eval(L, env, ctx)
            if lv.has_const() and isinstance(lv.const, str) and lv.const in DOTDOT and not pos:
                return self._set(env, R, lambda v: v.sanitize(("pathtraver",)))
            if lv.has_const() and isinstance(lv.const, str) and lv.const in QUOTES and not pos:
                # value proven free of a quote character
                if type(R) is ir.Index and R.slice is not None:
                    return self._set(env, R.obj, lambda v: v.sanitize(("q:inner" + lv.const,)))
                return self._set(env, R, lambda v: v.sanitize(QUOTE_SAFE))
            rv = self.eval(R, env, ctx)
            if pos and _const_collection(rv):
                env = self._parsed_origin(env, L, ctx)
                return self._set(env, L, lambda v: v.sanitize(("*",)))
            return env
        if op in ("==", "===", "!=", "!=="):
            eq = truth if op in ("==", "===") else not truth
            # x.indexOf("..") == -1  /  strpos(x, "..") === false
            for a, b in ((L, R), (R, L)):
                bv = self.eval(b, env, ctx)
                if type(a) is ir.Call and bv.has_const():
                    sub = self._dotdot_probe(a, env, ctx)
                    if sub is not None:
                        absent = (bv.const == -1 or bv.const is False or bv.const is None)
                        if absent == eq:
                            return self._set(env, sub, lambda v: v.sanitize(("pathtraver",)))
                        return env
            if eq:
                for a, b in ((L, R), (R, L)):
                    bv = self.eval(b, env, ctx)
                    if bv.has_const() and isinstance(bv.const, str) and bv.const:
                        env = self._parsed_origin(env, a, ctx)
                    if bv.has_const() and isinstance(bv.const, (str, int)) and not isinstance(bv.const, bool) \
                            and self.path(a) and self.path(a) in env:
                        c = bv.const
                        return self._set(env, a, lambda v: AV(const=c, typ=v.typ))
            return env
        if op in ("<", ">=", ">", "<="):
            # x.indexOf("..") < 0 / >= 0
            for a, b, o in ((L, R, op), (R, L, _flip(op))):
                bv = self.eval(b, env, ctx)
                if type(a) is ir.Call and bv.has_const() and bv.const in (0, -1):
                    sub = self._dotdot_probe(a, env, ctx)
                    if sub is not None:
                        absent = _absent_from(o, bv.const)
                        if absent is not None and absent == truth:
                            return self._set(env, sub, lambda v: v.sanitize(("pathtraver",)))
                        return env
        return env

    def _parsed_origin(self, env, expr, ctx):
        """``urlparse(u).netloc`` checked against an allow-list sanitizes ``u`` for redirects / SSRF."""
        if type(expr) is ir.Attr and expr.name in ("netloc", "hostname", "host", "Host", "authority"):
            base = self.eval(expr.obj, env, ctx)
            for fl in base.flags:
                if fl.startswith("parsed:"):
                    p = fl[7:]
                    if p in env:
                        env = dict(env)
                        env[p] = env[p].sanitize(("redirect", "ssrf"))
        return env

    def _dotdot_probe(self, call, env, ctx):
        """If ``call`` asks whether a value contains '..' return that value's expression."""
        f = call.func
        if type(f) is ir.Attr and f.name in ("indexOf", "find", "IndexOf", "contains", "includes", "Contains",
                                             "rfind", "lastIndexOf", "startswith", "endswith"):
            if call.args:
                a = self.eval(call.args[0], env, ctx)
                if a.has_const() and isinstance(a.const, str) and a.const in DOTDOT:
                    return f.obj
        if type(f) is ir.Name and f.id in ("strpos", "stripos", "str_contains") and len(call.args) >= 2:
            a = self.eval(call.args[1], env, ctx)
            if a.has_const() and a.const in DOTDOT:
                return call.args[0]
        return None

    def _refine_call(self, env, test, truth, ctx):
        f = test.func
        name = f.name if type(f) is ir.Attr else (f.id if type(f) is ir.Name else "")
        # canonical-path prefix check: `if full.startswith(base_dir)` (base not attacker-controlled)
        if truth and name in ("startswith", "startsWith", "StartsWith", "HasPrefix", "str_starts_with") and \
                test.args:
            if type(f) is ir.Attr and name != "HasPrefix":
                subj, pre = f.obj, test.args[0]
            elif len(test.args) >= 2:
                subj, pre = test.args[0], test.args[1]
            else:
                subj, pre = None, None
            if subj is not None:
                pv = self.eval(pre, env, ctx)
                if not pv.tainted and not (pv.has_const() and (not isinstance(pv.const, str) or len(pv.const) <= 1
                                                              or pv.const in QUOTES)):
                    env = self._set(env, subj, lambda v: v.sanitize(("pathtraver", "fileinclusion")))
        if truth and name in ("startswith", "endswith", "startsWith", "endsWith") and type(f) is ir.Attr and \
                test.args:
            a0 = self.eval(test.args[0], env, ctx)
            if a0.has_const() and a0.const in QUOTES:
                tag = ("q:start" if name.startswith("start") else "q:end") + a0.const
                return self._set(env, f.obj, lambda v: v.sanitize((tag,)))
        if name in ("contains", "includes", "Contains", "str_contains", "startswith", "startsWith") and \
                test.args:
            sub = self._dotdot_probe(test, env, ctx)
            if sub is not None and not truth:
                return self._set(env, sub, lambda v: v.sanitize(("pathtraver",)))
            if not truth and type(f) is ir.Attr and name in ("contains", "includes", "Contains"):
                a0 = self.eval(test.args[0], env, ctx)
                if a0.has_const() and a0.const in QUOTES:
                    return self._set(env, f.obj, lambda v: v.sanitize(QUOTE_SAFE))
            if truth and type(f) is ir.Attr and name in ("contains", "includes", "Contains"):
                rv = self.eval(f.obj, env, ctx)
                if _const_collection(rv):
                    return self._set(env, test.args[0], lambda v: v.sanitize(("*",)))
            return env
        if truth and name == "in_array" and len(test.args) >= 2:          # PHP allowlist
            hv = self.eval(test.args[1], env, ctx)
            if _const_collection(hv):
                needle = test.args[0]
                while True:                                                  # $_GET['x'] ?? ''
                    if type(needle) is ir.BoolOp and needle.values:
                        needle = needle.values[0]
                    elif type(needle) is ir.Cond and type(needle.test) is ir.Opaque:
                        needle = needle.body
                    else:
                        break
                return self._set(env, needle, lambda v: v.sanitize(("*",)))
        if truth and name in ("isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isNumeric",
                              "isDigits", "isAlphanumeric", "is_numeric", "ctype_digit", "ctype_alnum",
                              "isInteger", "IsNumber", "IsDigit"):
            target = f.obj if type(f) is ir.Attr and name in ("isdigit", "isnumeric", "isdecimal", "isalnum",
                                                              "isalpha") else (test.args[0] if test.args else None)
            if target is not None:
                return self._set(env, target, lambda v: v.sanitize(("*",)))
        if truth and name in ("fullmatch", "match", "matches", "test", "preg_match", "IsMatch", "MatchString"):
            rx, target = self._regex_guard(test, env, ctx)
            if rx is not None and target is not None and _strict_regex(rx, name):
                return self._set(env, target, lambda v: v.sanitize(("*",)))
        if truth and re.search(r"(?i)is_?safe_?(url|redirect)|url_has_allowed_host|isLocalUrl|IsLocalUrl", name):
            if test.args:
                return self._set(env, test.args[0], lambda v: v.sanitize(("redirect", "ssrf")))
        return env

    def _regex_guard(self, call, env, ctx):
        f = call.func
        name = f.name if type(f) is ir.Attr else (f.id if type(f) is ir.Name else "")
        args = call.args
        if name in ("fullmatch", "match") and len(args) >= 2:       # re.match(rx, s)
            rv = self.eval(args[0], env, ctx)
            return (rv.const if rv.has_const() else None), args[1]
        if name == "matches" and type(f) is ir.Attr and args:      # s.matches(rx) (Java)
            rv = self.eval(args[0], env, ctx)
            return (rv.const if rv.has_const() else None), f.obj
        if name == "test" and type(f) is ir.Attr and args:         # /rx/.test(s)
            rv = self.eval(f.obj, env, ctx)
            return (rv.const if rv.has_const() else None), args[0]
        if name in ("preg_match",) and len(args) >= 2:
            rv = self.eval(args[0], env, ctx)
            return (rv.const if rv.has_const() else None), args[1]
        if name in ("IsMatch", "MatchString") and len(args) >= 2:
            rv = self.eval(args[1] if name == "IsMatch" else args[0], env, ctx)
            return (rv.const if rv.has_const() else None), (args[0] if name == "IsMatch" else args[1])
        return None, None

    # ============================================================= expressions
    def eval(self, e, env, ctx) -> AV:
        if e is None:
            return CLEAN
        t = type(e)
        if t is ir.Const:
            v = e.value
            return AV(const=v, typ=_const_type(v, ctx.lang))
        if t is ir.Name:
            return self.eval_name(e, env, ctx)
        if t is ir.Attr:
            return self.eval_attr(e, env, ctx)
        if t is ir.Call:
            return self.eval_call(e, env, ctx)
        if t is ir.BinOp:
            return self.binop(e.op, self.eval(e.left, env, ctx), self.eval(e.right, env, ctx), ctx, e.loc)
        if t is ir.Concat:
            parts = [self.eval(p, env, ctx) for p in e.parts]
            if all(p.has_const() for p in parts):
                try:
                    s = "".join(CE._s(p.const, ctx.lang) for p in parts)
                    if len(s) <= 4096:
                        return AV(const=s, typ="str")
                except Exception:
                    pass
            return union_scalar([p.flatten() for p in parts], typ="str")
        if t is ir.Index:
            return self.eval_index(e, env, ctx)
        if t is ir.Compare:
            lv = self.eval(e.left, env, ctx)
            rv = self.eval(e.right, env, ctx)
            if lv.has_const() and (rv.has_const() or rv.fields is not None or rv.items is not None):
                rc = rv.const if rv.has_const() else _container_const(rv)
                c = CE.compare(e.op, lv.const, rc)
                if c is not UNKNOWN:
                    return AV(const=c, typ="bool")
            return AV(typ="bool")
        if t is ir.BoolOp:
            vals = []
            for v in e.values:
                av = self.eval(v, env, ctx)
                vals.append(av)
                tv = CE.truthy(av.const, ctx.lang) if av.has_const() else UNKNOWN
                if e.op == "and" and tv is False:
                    return av if ctx.spec.value_boolops else AV(const=False, typ="bool")
                if e.op == "or" and tv is True:
                    return av if ctx.spec.value_boolops else AV(const=True, typ="bool")
            if ctx.spec.value_boolops:
                if all(CE.truthy(v.const, ctx.lang) is (e.op == "and") for v in vals if v.has_const()) and \
                        all(v.has_const() for v in vals):
                    return vals[-1]
                if e.op == "or":
                    live = [v for v in vals if not (v.has_const() and CE.truthy(v.const, ctx.lang) is False)]
                    return join_all(live or vals)
                return join_all(vals)
            if all(v.has_const() for v in vals):
                return AV(const=(all if e.op == "and" else any)(CE.truthy(v.const, ctx.lang) for v in vals),
                          typ="bool")
            return AV(typ="bool")
        if t is ir.Not:
            v = self.eval(e.operand, env, ctx)
            tv = CE.truthy(v.const, ctx.lang) if v.has_const() else UNKNOWN
            return AV(const=(not tv) if tv is not UNKNOWN else UNKNOWN, typ="bool")
        if t is ir.UnaryOp:
            v = self.eval(e.operand, env, ctx)
            if v.has_const():
                try:
                    if e.op == "-" and CE._num(v.const):
                        return AV(const=-v.const)
                    if e.op == "+" and CE._num(v.const):
                        return v
                    if e.op == "!":
                        tv = CE.truthy(v.const, ctx.lang)
                        return AV(const=(not tv) if tv is not UNKNOWN else UNKNOWN, typ="bool")
                    if e.op == "~" and isinstance(v.const, int):
                        return AV(const=~v.const)
                except Exception:
                    pass
            if e.op in ("!", "not"):
                return AV(typ="bool")
            return v.replace(const=UNKNOWN)
        if t is ir.Cond:
            tv = self.eval(e.test, env, ctx)
            b = CE.truthy(tv.const, ctx.lang) if tv.has_const() else UNKNOWN
            if b is True:
                return self.eval(e.body, self.refine(env, e.test, True, ctx), ctx)
            if b is False:
                return self.eval(e.orelse, self.refine(env, e.test, False, ctx), ctx)
            return join(self.eval(e.body, self.refine(env, e.test, True, ctx), ctx),
                        self.eval(e.orelse, self.refine(env, e.test, False, ctx), ctx))
        if t is ir.ListLit:
            vals = [self.eval(x, env, ctx) for x in e.elts]
            if len(vals) > 64:
                return AV(items=(), elem=join_all(v.flatten() for v in vals), typ="list")
            return AV(items=tuple(vals), typ="list")
        if t is ir.DictLit:
            fields = {}
            elem = None
            for k, v in zip(e.keys, e.values):
                vv = self.eval(v, env, ctx)
                if k is None:
                    if vv.fields:
                        fields.update(vv.fields)
                    else:
                        elem = join(elem, vv.flatten())
                    continue
                kv = self.eval(k, env, ctx)
                if kv.has_const() and _hashable(kv.const):
                    fields[kv.const] = vv
                else:
                    elem = join(elem, vv.flatten())
                    if kv.tainted:
                        elem = join(elem, kv.flatten())
            return AV(fields=fields, elem=elem, typ="dict")
        if t is ir.Lambda:
            return AV(const=FuncRef(e.func, ctx.module, env), typ="function")
        if t is ir.Opaque:
            return union_scalar([self.eval(c, env, ctx).flatten() for c in e.children])
        return CLEAN

    def eval_name(self, e, env, ctx):
        v = env.get(e.id)
        if v is not None:
            return v
        m = ctx.module
        # module-level variable
        g = self.project.globals.get(m.name)
        if g and e.id in g and ctx.func is not m.toplevel:
            return g[e.id]
        q = m.imports.get(e.id)
        if q:
            so = ctx.spec.source_objects.get(q)
            if so:
                return tainted(Taint(so[0], so[1] or q, m.path, e.loc.line)).replace(typ=q)
            gv = self.global_value(q)
            if gv is not None:
                return gv
            return AV(typ=q)
        so = ctx.spec.source_objects.get(e.id)
        if so and ctx.lang in ("php", "javascript", "typescript", "csharp"):
            return tainted(Taint(so[0], so[1] or e.id, m.path, e.loc.line)).replace(typ=e.id)
        # functions / classes defined in this module
        local = f"{m.name}.{e.id}" if m.name else e.id
        if local in self.project.by_qual:
            return AV(const=FuncRef(self.project.by_qual[local][0], m, None), typ="function")
        if ctx.lang in ("java", "csharp") and ctx.self_typ:
            fv = self.field_value(ctx.self_typ, e.id, ctx)
            if fv is not None:
                return fv
        cls = self.class_for_name(e.id, m)
        if cls is not None:
            return AV(typ="class:" + cls.qualname)
        return CLEAN

    def eval_attr(self, e, env, ctx):
        p = self.path(e)
        if p and p in env:
            return env[p]
        q = self.qualify(e, env, ctx)
        if q:
            so = ctx.spec.source_objects.get(q)
            if so:
                return tainted(Taint(so[0], so[1] or q, ctx.module.path, e.loc.line)).replace(typ=q)
            gv = self.global_value(q)
            if gv is not None:
                return gv
            if ctx.lang in ("java", "csharp") and q in self.project.classes:
                return AV(typ="class:" + q)
        obj = self.eval(e.obj, env, ctx)
        if obj.fields is not None and e.name in obj.fields:
            return obj.fields[e.name]
        if obj.typ and obj.typ.startswith("class:"):
            fv = self.field_value(obj.typ[6:], e.name, ctx)
            if fv is not None:
                return fv
        if obj.typ and ctx.lang in ("java", "csharp", "go", "php", "javascript", "typescript") and not obj.tainted:
            fv = self.field_value(obj.typ, e.name, ctx)
            if fv is not None:
                return fv
        # a property that holds what the user typed (``txtEmail.Text`` on a form text box)
        if not obj.tainted and obj.typ and ctx.spec.source_attr is not None:
            hit = ctx.spec.source_attr(ctx, obj, e.name)
            if hit:
                return tainted(Taint(hit[0], hit[1], ctx.module.path, e.loc.line)).replace(typ="string")
        if e.name in ("length", "Length", "Count", "size") and ctx.lang != "python":
            if obj.has_const() and isinstance(obj.const, str):
                return AV(const=len(obj.const), typ="int")
            if obj.items is not None and obj.elem is None:
                return AV(const=len(obj.items), typ="int")
            return AV(typ="int")
        if obj.tainted and ctx.spec.clean_attr is not None and ctx.spec.clean_attr(ctx, obj, e.name):
            return AV(typ=(obj.typ + "." + e.name) if obj.typ else None)
        if obj.tainted:
            return obj.flatten().replace(typ=(obj.typ + "." + e.name) if obj.typ else None,
                                         const=UNKNOWN).with_step(ctx.module.path, e.loc.line, "." + e.name)
        return AV(typ=(q or ((obj.typ + "." + e.name) if obj.typ else None)))

    def eval_index(self, e, env, ctx):
        if env:
            p = self.path(e)
            if p is not None and p in env:
                return env[p]
        obj = self.eval(e.obj, env, ctx)
        if e.slice is not None:
            lo, hi, st = (self.eval(x, env, ctx) if x is not None else AV(const=None) for x in e.slice)
            if obj.has_const():
                c = CE.slice_(obj.const, lo.const, hi.const, st.const)
                if c is not UNKNOWN:
                    return AV(const=c, typ=obj.typ)
            if obj.items is not None and all(x.has_const() for x in (lo, hi, st)) and obj.elem is None:
                try:
                    return obj.replace(items=tuple(obj.items[slice(lo.const, hi.const, st.const)]))
                except Exception:
                    pass
            return obj.flatten().replace(const=UNKNOWN) if obj.tainted else AV(typ=obj.typ)
        idx = self.eval(e.index, env, ctx) if e.index is not None else CLEAN
        if idx.has_const():
            k = idx.const
            if obj.fields is not None and _hashable(k):
                if k in obj.fields:
                    return obj.fields[k]
                if obj.elem is None:
                    return CLEAN
                return obj.elem
            if obj.items is not None and isinstance(k, int) and not isinstance(k, bool):
                try:
                    v = obj.items[k]
                    if obj.elem is not None and obj.elem.tainted:
                        return join(v, obj.elem)
                    return v
                except IndexError:
                    if obj.elem is not None:
                        return obj.elem
                    return CLEAN
            if obj.has_const():
                c = CE.index(obj.const, k, ctx.lang)
                if c is not UNKNOWN:
                    return AV(const=c, typ="str" if isinstance(c, str) else None)
        if obj.tainted:
            return (obj.elem if obj.elem is not None and obj.items is None and obj.fields is None and not obj.taint
                    else obj.flatten()).replace(const=UNKNOWN, typ=_elem_type(obj.typ))
        return AV(typ=_elem_type(obj.typ))

    def binop(self, op, a: AV, b: AV, ctx, loc):
        op = op.rstrip("=") if op.endswith("=") and op not in ("==", "!=", "<=", ">=") else op
        if a.has_const() and b.has_const():
            c = CE.binop(op, a.const, b.const, ctx.lang)
            if c is not UNKNOWN:
                return AV(const=c, typ=_const_type(c, ctx.lang))
        if op == "+" and ctx.lang == "python":
            if a.items is not None and b.items is not None:
                return AV(items=a.items + b.items, elem=join(a.elem, b.elem) if (a.elem or b.elem) else None,
                          typ="list")
        typ = a.typ if a.typ == b.typ else None
        if op == "/" and ("Path" in (a.typ or "") or "Path" in (b.typ or "")):
            return union_scalar([a.flatten(), b.flatten()], typ="pathlib.Path")
        r = union_scalar([a.flatten(), b.flatten()], typ=typ)
        if op in ("-", "*", "/", "//", "<<", ">>", "&", "|", "^", "**") and \
                (a.typ in ("int", "float") or b.typ in ("int", "float")):
            # arithmetic on numbers: no longer an injectable string
            return AV(typ="int")
        return r

    # ================================================================ paths
    def path(self, e):
        t = type(e)
        if t is ir.Name:
            return e.id
        if t is ir.Attr:
            b = self.path(e.obj)
            return f"{b}.{e.name}" if b else None
        if t is ir.Index and type(e.index) is ir.Const and isinstance(e.index.value, (str, int)) and \
                not isinstance(e.index.value, bool):
            b = self.path(e.obj)
            return f"{b}[{e.index.value!r}]" if b else None
        return None

    def lookup(self, path, expr, env, ctx):
        v = env.get(path)
        if v is not None:
            return v
        return self.eval(expr, env, ctx)

    def qualify(self, e, env, ctx):
        """Import-resolved dotted name of an expression (None for local values)."""
        t = type(e)
        m = ctx.module
        if t is ir.Name:
            if e.id in env:
                v = env[e.id]
                if v.typ and v.typ.startswith("class:"):
                    return v.typ[6:]
                return None
            q = m.imports.get(e.id)
            if q:
                return q
            if ctx.lang in ("java", "csharp", "go", "php", "javascript", "typescript"):
                c = self.class_for_name(e.id, m)
                if c is not None:
                    return c.qualname
            g = self.project.globals.get(m.name)
            if g and e.id in g:
                return None
            return e.id
        if t is ir.Attr:
            b = self.qualify(e.obj, env, ctx)
            return f"{b}.{e.name}" if b else None
        return None

    def class_for_name(self, name, m):
        if not name or not name[:1].isalpha():
            return None
        q = m.imports.get(name)
        c = self.project.classes.get(q) if q else None
        if c is not None:
            return c
        if m.package:
            c = self.project.classes.get(f"{m.package}.{name}")
            if c is not None:
                return c
        c = self.project.classes.get(f"{m.name}.{name}") if m.name else None
        if c is not None:
            return c
        if m.lang in ("java", "csharp"):
            # nested class of the current file's classes
            for q2, c2 in m.classes.items():
                if c2.name == name:
                    return c2
            cands = self.project.classes_by_name.get(name)
            if cands and len(cands) == 1:
                return cands[0]
        return None

    def resolve_type(self, typ, m):
        if not typ:
            return None
        typ = re.sub(r"<.*>", "", typ).replace("[]", "").strip()
        if not typ:
            return None
        q = m.imports.get(typ)
        if q:
            return q
        if "." in typ:
            head, rest = typ.split(".", 1)
            hq = m.imports.get(head)
            if hq:
                return f"{hq}.{rest}"
        c = self.class_for_name(typ, m)
        if c is not None:
            return c.qualname
        return typ

    def shape_for_type(self, av, typ):
        if not typ:
            return av
        if MAP_TYPES.search(typ):
            return av.replace(fields={})
        if LIST_TYPES.search(typ):
            return av.replace(items=())
        return av

    def global_value(self, q):
        if "." not in q:
            return None
        mod, _, var = q.rpartition(".")
        g = self.project.globals.get(mod)
        if g is not None and var in g:
            return g[var]
        return None

    def field_value(self, cls_q, name, ctx, _seen=None):
        c = self.project.find_class(cls_q)
        if c is None:
            return None
        _seen = _seen if _seen is not None else set()
        if c.qualname in _seen or len(_seen) > 16:
            return None
        _seen.add(c.qualname)
        if name in c.field_inits:
            key = ("field", c.qualname, name)
            if key in self.memo:
                return self.memo[key]
            self.memo[key] = AV(typ=self.resolve_type(c.fields.get(name), ctx.module))
            mod = self._module_of(c, name)
            sub = Ctx(None, mod or ctx.module, ctx.spec, depth=ctx.depth + 1)
            sub.self_typ = c.qualname
            try:
                v = self.eval(c.field_inits[name], {}, sub)
            except Budget:
                raise
            except Exception:
                v = AV()
            if not v.typ and c.fields.get(name):
                v = v.replace(typ=self.resolve_type(c.fields.get(name), mod or ctx.module))
            self.memo[key] = v
            return v
        if name in c.fields:
            return AV(typ=self.resolve_type(c.fields[name], self._module_of(c, name) or ctx.module))
        for b in c.bases:
            r = self.field_value(b, name, ctx, _seen)
            if r is not None:
                return r
        return None

    def _module_of(self, c, member=None):
        path = (getattr(c, "field_files", None) or {}).get(member) or c.file
        for m in self.project.modules:
            if m.path == path:
                return m
        return None

    # ================================================================ calls
    def eval_call(self, e, env, ctx) -> AV:
        f = e.func
        recv = None
        recv_path = None
        recv_expr = None
        method = ""
        qual = None
        if type(f) is ir.Attr:
            method = f.name
            recv_expr = f.obj
            recv = self.eval(f.obj, env, ctx)
            recv_path = self._lvalue(f.obj)
            rq = self.qualify(f.obj, env, ctx)
            qual = f"{rq}.{method}" if rq else None
        elif type(f) is ir.Name:
            method = f.id
            if f.id in env:
                fv = env[f.id]
                if isinstance(fv.const, FuncRef):
                    args = [self.eval(a, env, ctx) for a in e.args]
                    return self.call_function(fv.const.func, fv.const.module, args, {}, None, ctx, e.loc,
                                              closure=fv.const.env)
            else:
                qual = self.qualify(f, env, ctx)
        else:
            fv = self.eval(f, env, ctx)
            if isinstance(fv.const, FuncRef):
                args = [self.eval(a, env, ctx) for a in e.args]
                return self.call_function(fv.const.func, fv.const.module, args, {}, None, ctx, e.loc)
            method = "<expr>"
        if e.new and e.type_name:
            tq = self.resolve_type(e.type_name, ctx.module)
            qual = tq
            method = _simple(e.type_name)
        args = [self.eval(a, env, ctx) for a in e.args]
        kwargs = {k: self.eval(v, env, ctx) for k, v in e.kwargs.items()}
        cands = []
        if qual:
            cands.append(qual)
            if e.new:
                cands.append("new " + qual)
                s = _simple(qual)
                cands.append("new " + s)
        if recv is not None:
            if recv.typ and not recv.typ.startswith("class:"):
                rt = re.sub(r"<.*>", "", recv.typ)
                cands.append(f"{rt}.{method}")
                s = _simple(rt)
                if s != rt:
                    cands.append(f"{s}.{method}")
            if recv_path and not ctx.spec.models_type(re.sub(r"<.*>", "", recv.typ or "")):
                # receiver-name patterns ($db.query) stand in for a type the spec does not model
                cands.append("$" + recv_path.rsplit(".", 1)[-1].lower() + "." + method)
            cands.append("*." + method)
        elif not qual:
            cands.append(method)
        cs = CallSite(call=e, method=method, cands=cands, args=args, kwargs=kwargs, recv=recv,
                      recv_path=recv_path, recv_expr=recv_expr, ctx=ctx, interp=self, qual=qual, loc=e.loc,
                      arg_exprs=e.args, kw_exprs=e.kwargs, env=env)
        spec = ctx.spec
        rflags = None
        for fl in spec.find("flag", method, cands):
            try:
                got = fl.fn(cs)
            except Exception:
                got = None
            if not got:
                continue
            if fl.target == "recv" and recv is not None:
                recv = recv.replace(flags=recv.flags | frozenset(got))
                cs.recv = recv
                if recv_path:
                    env[recv_path] = recv
            else:
                rflags = (rflags or frozenset()) | frozenset(got)
        if qual and recv is not None and (not recv.typ or recv.typ == qual.rsplit(".", 1)[0]) \
                and self.project.functions(qual):
            # a call into one of the project's own modules (db.find → ./db.js find): only specs that
            # name it exactly apply; generic receiver-name / wildcard library patterns do not
            spec = _ExactSpec(spec)
        res = self._eval_call2(e, cs, env, ctx, spec)
        if rflags:
            res = res.replace(flags=res.flags | rflags)
        return res

    def _eval_call2(self, e, cs, env, ctx, spec):
        method, cands, args, kwargs, recv, recv_path, qual = (cs.method, cs.cands, cs.args, cs.kwargs, cs.recv,
                                                              cs.recv_path, cs.qual)
        # ---- structural checks
        for chk in spec.find("chk", method, cands):
            try:
                msg = chk.when(cs) if chk.when else "insecure call"
            except Exception:
                msg = None
            if msg:
                self.report_structural(chk.vuln, e.loc, ctx, msg, chk.confidence)
        # ---- sinks
        sink_kinds = set()
        for sk in spec.find("sink", method, cands):
            try:
                if sk.when is not None and not sk.when(cs):
                    continue
            except Exception:
                continue
            sink_kinds.add(sk.vuln)
            vals = []
            if sk.pick is not None:
                try:
                    vals = list(sk.pick(cs) or ())
                except Exception:
                    vals = []
            elif sk.args is None:
                vals.extend(args)
                vals.extend(kwargs.values())
            else:
                for i in sk.args:
                    if i == -1 and args:
                        vals.extend(args[-1:])
                    elif i == "rest":
                        vals.extend(args[1:])
                    elif isinstance(i, int) and i < len(args):
                        vals.append(args[i])
                for k in sk.kwargs:
                    if k in kwargs:
                        vals.append(kwargs[k])
            if sk.receiver and recv is not None:
                vals.append(recv)
            for v in vals:
                if v is None:
                    continue
                self.sink(v, sk.vuln, e.loc, ctx, sk.desc or ".".join(cands[:1]) or method,
                          accepts=sk.accepts, confidence=sk.confidence)
        # ---- sanitizers
        sans = spec.find("san", method, cands)
        if not sans:
            ck = spec.custom_sanitizer(method)
            if ck and (recv is None or not recv.tainted or args):
                base = union_scalar(args or ([recv] if recv is not None else []))
                return base.sanitize(ck).replace(typ="str")
        if sans:
            res = None
            for sn in sans:
                if sn.when is not None:
                    try:
                        if not sn.when(cs):
                            continue
                    except Exception:
                        continue
                if sn.clean:
                    # type conversions neutralise injection, but a weak random number stays weak
                    ins = list(args) + ([recv] if recv is not None else [])
                    wr = [v for v in ins if any(t.kind == "weakrand" for t in v.all_taint())]
                    if wr:
                        u = union_scalar([v.flatten() for v in wr])
                        return u.replace(taint=frozenset(t for t in u.taint if t.kind == "weakrand"),
                                         typ=self._ret_type(spec, method, cands))
                    return AV(typ=self._ret_type(spec, method, cands))
                ins = [args[i] for i in sn.args if i < len(args)] if sn.args is not None else \
                    list(args) + ([recv] if recv is not None else [])
                base = union_scalar([v.flatten() for v in ins]) if ins else CLEAN
                r = base.sanitize(sn.kinds).with_step(ctx.module.path, e.loc.line, f"sanitized by {method}")
                res = r if res is None else res.sanitize(sn.kinds)
            if res is not None:
                return res.replace(typ=self._ret_type(spec, method, cands) or res.typ)
        # ---- sources
        srcs = spec.find("src", method, cands)
        for sr in srcs:
            if sr.when is not None:
                try:
                    if not sr.when(cs):
                        continue
                except Exception:
                    continue
            t = Taint(sr.kind, sr.desc or (cands[0] if cands else method), ctx.module.path, e.loc.line)
            av = tainted(t)
            if sr.into_arg is not None:
                if sr.into_arg < len(e.args):
                    p = self.path(e.args[sr.into_arg])
                    if p:
                        env[p] = av.replace(typ=args[sr.into_arg].typ)
                return CLEAN
            return av.replace(typ=sr.typ or self._ret_type(spec, method, cands))
        # ---- query / file / command APIs return server data, not the attacker's input
        if sink_kinds and sink_kinds <= CLEAN_RESULT_KINDS:
            # completion callbacks (exec(cmd, (err, out) => ...)) still run with the caller's variables
            for a in args:
                if isinstance(a.const, FuncRef) and ctx.depth < self.max_depth:
                    self._run_closure(a.const, [CLEAN] * len(a.const.func.params), env, ctx)
            return AV(typ=self._ret_type(spec, method, cands))
        # ---- clean calls
        if spec.find("clean", method, cands):
            return AV(typ=self._ret_type(spec, method, cands))
        # ---- builtin models (containers, strings, conversions)
        r = self.model_call(cs)
        if r is not None:
            return r
        # ---- user-defined functions
        targets = self.resolve_user(cs)
        if targets:
            out = None
            for fn, mod in targets:
                rv = self.call_function(fn, mod, args, kwargs, recv, ctx, e.loc, recv_path=recv_path,
                                        arg_exprs=e.args, env=env)
                out = join(out, rv)
            if e.new or (qual and self.project.find_class(qual) is not None and
                         ctx.lang == "python" and targets and targets[0][0].name == "__init__"):
                cq = qual or ""
                return AV(typ=cq)
            return out if out is not None else CLEAN
        # ---- callbacks passed to an unmodelled call (promises, array methods, event handlers)
        #      run with the caller's variables in scope; array-style callbacks get the element
        cb_ret = None
        for a in args:
            if isinstance(a.const, FuncRef) and ctx.depth < self.max_depth:
                fr = a.const
                el = self.iter_elem(recv) if recv is not None and recv.tainted else CLEAN
                cb_args = [el] * len(fr.func.params)
                rv = self._run_closure(fr, cb_args, env, ctx)
                if method in ("map", "flatMap", "then", "reduce", "filter", "find", "sort", "apply", "call"):
                    cb_ret = join(cb_ret, rv)
        if e.new or (qual and self.project.find_class(qual) is not None):
            cq = qual
            c = self.project.find_class(cq) if cq else None
            typ = c.qualname if c else (cq or _simple(e.type_name or ""))
            if c is None and e.new:
                typ = self._ret_type(spec, method, cands) or typ
            av = union_scalar(args + list(kwargs.values()), typ=typ)
            return self.shape_for_type(av, typ) if not av.tainted else av
        # ---- default: taint flows through
        rt = self._ret_type(spec, method, cands)
        ins = list(args) + list(kwargs.values())
        if recv is not None and not (recv.typ or "").startswith("class:"):
            ins.append(recv)
        res = union_scalar([v.flatten() for v in ins if not isinstance(v.const, FuncRef)], typ=rt)
        if res.tainted and method.lower() not in KNOWN_PROPAGATORS and not cands[0].startswith("$"):
            res = res.replace(flags=res.flags | {"approx"})
        if cb_ret is not None and cb_ret.tainted:
            res = join(res, cb_ret.flatten())
        if res.tainted:
            res = res.with_step(ctx.module.path, e.loc.line, f"through {method}()")
        # mutating method on a local: argument taint flows into the receiver
        if recv_path and method in MUTATORS and any(a.tainted for a in args) and recv is not None:
            env[recv_path] = union_scalar([recv.flatten()] + [a.flatten() for a in args], typ=recv.typ)
        return res

    def _ret_type(self, spec, method, cands):
        r = spec.find("ret", method, cands)
        return r[0].typ if r else None

    def _lvalue(self, e):
        t = type(e)
        if t in (ir.Name, ir.Attr):
            return self.path(e)
        if t is ir.Call and type(e.func) is ir.Attr and e.func.name in FLUENT:
            return self._lvalue(e.func.obj)
        return None

    # ----------------------------------------------------------- builtin models
    def model_call(self, cs: CallSite):
        m = cs.method
        recv = cs.recv
        args = cs.args
        env = cs.env
        lang = cs.ctx.lang
        # str.replace("'", "&apos;") / replaceAll("'", "''") removes a quote character
        if recv is not None and m in ("replace", "replaceAll", "Replace", "str_replace") and len(args) >= 2 and \
                recv.tainted:
            a0, a1 = (args[0], args[1])
            if lang == "php" and m == "str_replace" and len(args) >= 3:
                a0, a1 = args[0], args[1]
            if a0.has_const() and a0.const in QUOTES and a1.has_const() and isinstance(a1.const, str) and \
                    (a0.const not in a1.const or a1.const == a0.const * 2):
                return union_scalar([recv.flatten(), a1]).sanitize(QUOTE_SAFE).with_step(
                    cs.ctx.module.path, cs.loc.line, f"quotes neutralised by {m}()")
        # constant folding of string methods
        if recv is not None and recv.has_const() and isinstance(recv.const, str) and \
                all(a.has_const() for a in args):
            c = CE.string_method(recv.const, m, [a.const for a in args])
            if c is not UNKNOWN:
                return AV(const=c, typ=_const_type(c, lang))
        if lang == "python" and recv is None and cs.qual in ("len", "str", "int", "abs", "min", "max") and \
                args and all(a.has_const() for a in args):
            c = CE.py_builtin(cs.qual, [a.const for a in args])
            if c is not UNKNOWN:
                return AV(const=c, typ=_const_type(c, lang))
        if recv is None:
            return None
        kind = _container_kind(recv)
        rp = cs.recv_path
        # java.util.Properties: resolve keys from the project's *.properties files
        if m == "getProperty" and args and "Properties" in (recv.typ or "") and args[0].has_const():
            v = self.project.properties.get(args[0].const)
            if v is not None:
                return AV(const=v, typ="String")
            if recv.fields is not None and args[0].const in recv.fields:
                return recv.fields[args[0].const]
            return args[1] if len(args) > 1 else CLEAN
        # ---------- configparser-style section/key store
        if m == "set" and len(args) == 3 and kind in ("map", None) and lang == "python":
            sec, key, val = args
            if sec.has_const() and key.has_const():
                cont = recv if recv.fields is not None else recv.replace(fields={})
                f = dict(cont.fields)
                f[(sec.const, key.const)] = val
                if rp:
                    env[rp] = cont.replace(fields=f)
                return CLEAN
        if m == "get" and len(args) >= 2 and recv.fields is not None and lang == "python":
            sec, key = args[0], args[1]
            if sec.has_const() and key.has_const() and (sec.const, key.const) in recv.fields:
                return recv.fields[(sec.const, key.const)]
        if kind == "list":
            items = list(recv.items) if recv.items is not None else None
            if m in APPEND and args:
                if len(args) == 2 and lang in ("java", "csharp") and args[0].typ == "int":
                    v = args[1]
                    if items is not None and args[0].has_const() and 0 <= args[0].const <= len(items):
                        items.insert(args[0].const, v)
                        new = recv.replace(items=tuple(items))
                    else:
                        new = recv.replace(items=None, elem=join(recv.elem, union_scalar(
                            list(recv.items or ()) + [v.flatten()])))
                else:
                    v = args[-1]
                    new = recv.replace(items=tuple(items + [v])) if items is not None and len(items) < 64 else \
                        recv.replace(elem=join(recv.elem, v.flatten()))
                if rp:
                    env[rp] = new
                return AV(const=True, typ="bool") if lang == "java" else new if m in FLUENT else CLEAN
            if m in PREPEND and args:
                new = recv.replace(items=tuple([args[-1]] + items)) if items is not None else \
                    recv.replace(elem=join(recv.elem, args[-1].flatten()))
                if rp:
                    env[rp] = new
                return CLEAN
            if m == "insert" and len(args) == 2:
                i, v = args
                if items is not None and i.has_const() and isinstance(i.const, int):
                    items.insert(i.const, v)
                    new = recv.replace(items=tuple(items))
                else:
                    new = recv.replace(elem=join(recv.elem, v.flatten()))
                if rp:
                    env[rp] = new
                return CLEAN
            if m in EXTEND and args:
                src = args[-1]
                if items is not None and src.items is not None and src.elem is None:
                    new = recv.replace(items=tuple(items + list(src.items)))
                else:
                    new = recv.replace(elem=join(recv.elem, src.flatten()))
                if rp:
                    env[rp] = new
                return CLEAN
            if m in POP_LAST | POP_FIRST | {"remove", "RemoveAt", "splice"}:
                if items is None:
                    return recv.elem if recv.elem is not None else CLEAN
                if not items:
                    return CLEAN
                idx = None
                if args and args[0].has_const() and isinstance(args[0].const, int) and \
                        not isinstance(args[0].const, bool):
                    if m in ("pop", "remove", "RemoveAt") or (m == "remove" and lang in ("java", "csharp")):
                        idx = args[0].const
                elif m in POP_FIRST and not args:
                    idx = 0
                elif m in POP_LAST and not args:
                    idx = len(items) - 1
                elif m == "remove" and args and lang == "python":
                    # list.remove(value): drop the first equal element when known
                    for j, it in enumerate(items):
                        if it.has_const() and args[0].has_const() and it.const == args[0].const:
                            idx = j
                            break
                    if idx is not None:
                        out = items.pop(idx)
                        if rp:
                            env[rp] = recv.replace(items=tuple(items))
                        return CLEAN
                if idx is not None and -len(items) <= idx < len(items):
                    out = items.pop(idx)
                    if rp:
                        env[rp] = recv.replace(items=tuple(items))
                    return out
                if rp:
                    env[rp] = recv.replace(items=None, elem=join_all(items + ([recv.elem] if recv.elem else [])))
                return join_all(items)
            if m in LIST_GET:
                if not args and m in ("getFirst", "peek", "peekFirst", "first") and items:
                    return items[0]
                if not args and m in ("getLast", "peekLast", "last") and items:
                    return items[-1]
                if args and args[0].has_const() and items is not None and isinstance(args[0].const, int):
                    try:
                        v = items[args[0].const]
                        return join(v, recv.elem) if recv.elem is not None and recv.elem.tainted else v
                    except IndexError:
                        return recv.elem or CLEAN
                return union_scalar(list(items or ()) + ([recv.elem] if recv.elem else []), typ=None)
            if m in ("set",) and len(args) == 2 and lang in ("java",):
                i, v = args
                if items is not None and i.has_const() and isinstance(i.const, int) and 0 <= i.const < len(items):
                    items[i.const] = v
                    new = recv.replace(items=tuple(items))
                else:
                    new = recv.replace(elem=join(recv.elem, v.flatten()))
                if rp:
                    env[rp] = new
                return CLEAN
            if m in ("copy", "toArray", "clone", "slice", "ToArray", "ToList", "subList", "reversed", "iterator",
                     "listIterator", "stream"):
                return recv
            if m in ("size", "count", "Count", "isEmpty", "contains", "index", "indexOf", "includes",
                     "Contains", "clear", "sort", "len"):
                if m == "clear" and rp:
                    env[rp] = recv.replace(items=(), elem=None)
                return AV(typ="int")
            if m in ("join",) and lang in ("javascript", "typescript"):
                return union_scalar(list(items or ()) + ([recv.elem] if recv.elem else []), typ="str")
        if kind == "map":
            fields = recv.fields if recv.fields is not None else {}
            if m in MAP_PUT and len(args) >= 2 and not (m == "set" and lang == "python"):
                k, v = args[0], args[1]
                if m in ("setdefault", "putIfAbsent", "TryAdd") and k.has_const() and k.const in fields:
                    return fields[k.const]
                new = self.container_store(recv if recv.fields is not None else recv.replace(fields={}), k, v)
                if rp:
                    env[rp] = new
                return v if m == "setdefault" else CLEAN
            if m in MAP_GET | {"pop", "remove", "Remove"} and args:
                k = args[0]
                if k.has_const() and _hashable(k.const):
                    if k.const in fields:
                        v = fields[k.const]
                        if m in ("pop", "remove", "Remove") and rp:
                            nf = dict(fields)
                            nf.pop(k.const, None)
                            env[rp] = recv.replace(fields=nf)
                        return v
                    if recv.elem is not None:
                        return recv.elem
                    if m in ("getProperty", "getOrDefault", "get", "GetValueOrDefault") and len(args) > 1:
                        return args[1]
                    return CLEAN if not recv.tainted else recv.flatten()
                return union_scalar(list(fields.values()) + ([recv.elem] if recv.elem else []) +
                                    ([args[1]] if len(args) > 1 else []))
            if m in ("update", "putAll") and args:
                src = args[0]
                if src.fields is not None:
                    nf = dict(fields)
                    nf.update(src.fields)
                    new = recv.replace(fields=nf, elem=join(recv.elem, src.elem) if src.elem else recv.elem)
                else:
                    new = recv.replace(elem=join(recv.elem, src.flatten()))
                if rp:
                    env[rp] = new
                return CLEAN
            if m in ("keys", "keySet", "Keys"):
                return AV(items=tuple(AV(const=k) for k in fields if _hashable(k)),
                          elem=recv.elem if recv.elem is not None and recv.elem.tainted and lang == "python" else None)
            if m in ("values", "Values", "entrySet", "items"):
                return AV(items=tuple(fields.values()), elem=recv.elem)
            if m in ("containsKey", "ContainsKey", "has_key", "size", "isEmpty", "Count", "has", "containsValue"):
                return AV(typ="bool")
            if m in ("copy", "clone"):
                return recv
        if kind == "builder":
            if m in ("append", "Append", "AppendLine", "insert", "Insert", "write", "WriteString", "WriteLine",
                     "Write", "concat"):
                vals = [recv.flatten()] + [a.flatten() for a in (args[1:] if m in ("insert", "Insert") else args)]
                new = union_scalar(vals, typ=recv.typ)
                if all(v.has_const() for v in vals) and m in ("append", "Append") and recv.has_const():
                    try:
                        new = AV(const="".join(CE._s(v.const, lang) for v in vals), typ=recv.typ)
                    except Exception:
                        pass
                if rp:
                    env[rp] = new
                return new
            if m in ("toString", "ToString", "String", "getvalue", "getBuffer", "substring", "reverse"):
                if m == "reverse" and recv.has_const():
                    return recv.replace(const=recv.const[::-1])
                if m == "substring" and recv.has_const():
                    c = CE.string_method(recv.const, "substring", [a.const for a in args])
                    if c is not UNKNOWN:
                        return AV(const=c, typ="String")
                return recv.replace(typ="String")
            if m in ("replace", "delete", "deleteCharAt", "setLength", "setCharAt"):
                if m == "replace" and len(args) == 3:
                    new = union_scalar([recv.flatten(), args[2].flatten()], typ=recv.typ)
                    if rp:
                        env[rp] = new
                    return new
                return recv
        return None

    # ----------------------------------------------------------- resolution
    def resolve_user(self, cs: CallSite):
        P = self.project
        ctx = cs.ctx
        m = ctx.module
        nargs = len(cs.args)
        out = []
        if cs.recv is None:
            if cs.qual:
                for fn in P.functions(cs.qual):
                    out.append((fn, self._module_of_func(fn)))
                if out:
                    return out
                c = P.find_class(cs.qual) if (ctx.lang == "python" or cs.call.new) else None
                if c is not None:
                    init = P.methods(c.qualname, "__init__" if ctx.lang == "python" else c.name, nargs)
                    return [(fn, self._module_of_func(fn)) for fn in init] if ctx.lang == "python" else []
            # same-module (nested) function by simple name
            for fn in P.by_name.get(cs.method, ()):
                if fn.file == m.path and (fn.cls is None or ctx.lang != "python"):
                    if ctx.lang in ("java", "csharp") and ctx.self_typ and fn.cls and \
                            not self._is_class_or_outer(fn.cls, ctx.self_typ):
                        continue
                    out.append((fn, m))
            if out:
                return _arity_filter(out, nargs)
            if ctx.lang in ("java", "csharp") and ctx.self_typ:
                ms = P.methods(ctx.self_typ, cs.method, nargs)
                return [(fn, self._module_of_func(fn)) for fn in ms]
            # Go calls functions of its own package by bare name, so two packages that both
            # define ``NewProfile`` must not be merged into one call
            if ctx.lang == "go" and cs.method in P.by_name:
                pkg = getattr(m, "package", "") or ""
                same = [fn for fn in P.by_name[cs.method]
                        if fn.cls is None and fn.qualname.rsplit(".", 1)[0] == pkg]
                if same:
                    return _arity_filter([(fn, self._module_of_func(fn)) for fn in same], nargs)
            if ctx.lang in ("javascript", "typescript", "php", "go") and cs.method in P.by_name:
                fns = P.by_name[cs.method]
                if len(fns) <= 3:
                    return [(fn, self._module_of_func(fn)) for fn in fns if fn.cls is None]
            return out
        typ = cs.recv.typ or ""
        if typ.startswith("class:"):
            typ = typ[6:]
        if typ:
            ms = P.methods(typ, cs.method, nargs)
            if ms:
                live = [fn for fn in ms if fn.body]
                if live:
                    return [(fn, self._module_of_func(fn)) for fn in live]
                impls = P.implementations(typ, cs.method, nargs)
                if impls:
                    return [(fn, self._module_of_func(fn)) for fn in impls if fn.body]
            elif P.find_class(typ) is not None:
                impls = P.implementations(typ, cs.method, nargs)
                if impls:
                    return [(fn, self._module_of_func(fn)) for fn in impls if fn.body]
        if cs.qual:
            for fn in P.functions(cs.qual):
                out.append((fn, self._module_of_func(fn)))
        return out

    def _is_class_or_outer(self, fn_cls, self_typ):
        return self_typ == fn_cls or self_typ.startswith(fn_cls + ".") or fn_cls.startswith(self_typ + ".")

    def _module_of_func(self, fn):
        mod = self._mod_cache.get(fn.file) if hasattr(self, "_mod_cache") else None
        if mod is None:
            if not hasattr(self, "_mod_cache"):
                self._mod_cache = {mm.path: mm for mm in self.project.modules}
            mod = self._mod_cache.get(fn.file)
        return mod

    def call_function(self, fn, mod, args, kwargs, recv, ctx, loc, recv_path=None, closure=None,
                      arg_exprs=None, env=None):
        if mod is None or mod.lang not in self.specs:
            return union_scalar(list(args) + list(kwargs.values()))
        if ctx.depth >= self.max_depth or fn.qualname in ctx.stack:
            return union_scalar([a.flatten() for a in list(args) + list(kwargs.values())])
        bound = self.bind(fn, args, kwargs, recv)
        sig = (id(fn),) + tuple(_sig(v) for v in bound)
        summ = self.memo.get(sig)
        if summ is None:
            summ = self.summarize(fn, mod, bound, ctx, closure)
            self.memo[sig] = summ
        # map placeholders back to the caller's values
        ret = self.subst(summ.ret, bound, ctx, loc, fn)
        for d in summ.deferred:
            if d.param < len(bound):
                actual = bound[d.param]
                self._fire_deferred(d, actual, ctx, loc, fn)
        # writes into mutable arguments (e.g. a list / builder passed in)
        if arg_exprs is not None and env is not None:
            for i, w in summ.mutated.items():
                if i < len(arg_exprs):
                    p = self.path(arg_exprs[i]) if i >= 0 else None
                    if p and p in env:
                        env[p] = join(env[p], self.subst(w, bound, ctx, loc, fn))
        return ret

    def _run_closure(self, fr, args, env, ctx):
        """Analyse a callback body in the caller's scope (not memoised: the closure differs)."""
        fn = fr.func
        key = ("closure", id(fn))
        if key in ctx.stack or fn.qualname in ctx.stack:
            return CLEAN
        mod = fr.module or ctx.module
        sub = Ctx(fn, mod, self.specs.get(mod.lang, ctx.spec), depth=ctx.depth + 1, summarizing=ctx.summarizing,
                  stack=ctx.stack + (fn.qualname,))
        sub.deferred = ctx.deferred
        sub.stmts = ctx.stmts
        cenv = dict(fr.env or {})
        cenv.update(env)
        for p, v in zip(fn.params, args):
            cenv[p.name] = v
        try:
            self.exec_block(fn.body, cenv, sub)
        except Budget:
            raise
        except RecursionError:
            return CLEAN
        ctx.stmts = sub.stmts
        rets = [v for v, _ in sub.returns]
        return join_all(rets) if rets else CLEAN

    def bind(self, fn, args, kwargs, recv):
        params = fn.params
        vals = []
        ai = 0
        is_py = fn.lang == "python"
        for i, p in enumerate(params):
            if is_py and i == 0 and p.name in ("self", "cls") and fn.cls:
                vals.append(recv if recv is not None else AV(typ=fn.cls))
                continue
            # Go methods list their receiver as the first parameter (``func (p *P) Get(uid)``);
            # ``p.Get(x)`` binds the receiver there and ``x`` to the next one
            if i == 0 and fn.meta.get("go_receiver") and fn.cls:
                vals.append(recv if recv is not None else AV(typ=fn.cls))
                continue
            if p.name.startswith("**"):
                vals.append(AV(fields=dict(kwargs)))
                continue
            if p.name.startswith("*") or (p.type or "").endswith("..."):
                rest = args[ai:]
                ai = len(args)
                vals.append(AV(items=tuple(rest)))
                continue
            if p.name in kwargs:
                vals.append(kwargs[p.name])
            elif ai < len(args):
                vals.append(args[ai])
                ai += 1
            else:
                vals.append(AV(typ=p.type) if p.default is None else AV())
        return vals

    def summarize(self, fn, mod, bound, caller, closure):
        spec = self.specs[mod.lang]
        ctx = Ctx(fn, mod, spec, depth=caller.depth + 1, summarizing=True,
                  stack=caller.stack + (caller.func.qualname if caller.func else "",))
        env = dict(closure) if closure else {}
        for i, (p, v) in enumerate(zip(fn.params, bound)):
            env[p.name] = self._placeholder(v, i, mod, p)
        if fn.cls and mod.lang != "python":
            env.setdefault("this", AV(typ=fn.cls))
        self.in_progress.add(fn.qualname)
        try:
            out = self.exec_block(fn.body, env, ctx)
        except Budget:
            out = None
            self.errors.append(f"{mod.path}:{fn.loc.line} {fn.name}: budget exceeded in callee")
        except RecursionError:
            out = None
        finally:
            self.in_progress.discard(fn.qualname)
        rets = [v for v, _ in ctx.returns]
        ret = join_all(rets) if rets else CLEAN
        if fn.return_type and not ret.typ:
            ret = ret.replace(typ=self.resolve_type(fn.return_type, mod))
        mutated = {}
        if out is not None:
            for i, p in enumerate(fn.params):
                v = out.get(p.name)
                if v is not None and i < len(bound) and v is not env.get(p.name):
                    if v.all_taint() - env[p.name].all_taint():
                        mutated[i] = v
        return Summary(ret=ret, deferred=ctx.deferred, mutated=mutated)

    def _placeholder(self, v: AV, i: int, mod, p):
        if not v.tainted:
            return v
        ph = Taint(PARAM, str(i), mod.path, 0)
        # keep the shape (containers) but replace every taint label with the placeholder
        return _retaint(v, ph)

    def subst(self, av: AV, bound, ctx, loc, fn) -> AV:
        if not av.tainted:
            return av
        return _subst(av, bound, ctx.module.path, loc.line, fn.name)

    def _fire_deferred(self, d: Deferred, actual: AV, ctx, loc, fn):
        if not actual.tainted:
            return
        steps = tuple(d.steps)
        call_step = Step(ctx.module.path, loc.line, f"passed to {fn.name}()")
        if actual.is_safe_for(d.kind) or actual.flatten().is_safe_for(d.kind):
            return
        kinds = {t.kind for t in actual.all_taint()}
        acc = tuple(d.accepts) + (("local", "file") if self.accept_local and "remote" in d.accepts else ())
        real = [t for t in actual.all_taint() if t.kind in acc]
        if PARAM in kinds and ctx.summarizing:
            # still symbolic in the caller: propagate the deferred sink upward
            for t in actual.all_taint():
                if t.kind == PARAM:
                    ctx.deferred.append(Deferred(int(t.source), d.kind, d.lang, d.file, d.line, d.col,
                                                 d.end_line, d.accepts, d.sink, (call_step,) + steps,
                                                 d.confidence))
        if real:
            trace = list(actual.deep_trace()) + [call_step] + list(steps)
            self._record(d.kind, d.lang, d.file, d.line, d.col, d.end_line, trace, real[0], d.sink,
                         d.confidence if "approx" not in actual.flags else "medium")

    # ================================================================ reporting
    def _hardcoded_signing_key(self, s, ctx):
        """A framework signing key (Flask / Django SECRET_KEY, a JWT secret) set to a
        string literal: anyone with the source can forge sessions and tokens."""
        v = s.value
        if type(v) is not ir.Const or not isinstance(v.value, str) or not v.value.strip():
            return
        for tg in s.targets:
            name = _assigned_key(tg)
            if name and _SIGNING_KEY.match(name):
                self._record("hardcodedkey", ctx.lang, ctx.module.path, s.loc.line, s.loc.col,
                             s.loc.end_line or s.loc.line, [], None,
                             f"{name} is set to a string literal in the source", "high")
                return

    def _weak_secret(self, v, loc, ctx, what):
        """A token / secret / nonce built from a non-cryptographic random generator."""
        if any(t.kind == "weakrand" for t in v.all_taint()):
            self.sink(v, "weakrand", loc, ctx, f"security-sensitive value ({what})", accepts=("weakrand",),
                      confidence="medium")

    def sink(self, v: AV, kind, loc, ctx, desc, accepts=("remote",), confidence="high"):
        taint = v.all_taint()
        if not taint:
            return
        if v.is_safe_for(kind) or _quoted_literal_safe(v, kind):
            return
        if (v.items is not None or v.fields is not None or v.elem is not None) and \
                v.flatten().is_safe_for(kind):
            return
        if self.accept_local and "remote" in accepts:
            accepts = tuple(accepts) + ("local", "file")
        real = [t for t in taint if t.kind in accepts]
        phs = [t for t in taint if t.kind == PARAM]
        step = Step(ctx.module.path, loc.line, f"sink: {desc}")
        if confidence == "high" and ("approx" in v.flags or "approx" in v.flatten().flags):
            confidence = "medium"
        if real:
            trace = list(v.deep_trace()) + [step]
            self._record(kind, ctx.lang, ctx.module.path, loc.line, loc.col, loc.end_line or loc.line,
                         trace, _best_source(real), desc, confidence)
        if phs and ctx.summarizing:
            for t in phs:
                ctx.deferred.append(Deferred(int(t.source), kind, ctx.lang, ctx.module.path, loc.line, loc.col,
                                             loc.end_line or loc.line, tuple(accepts), desc,
                                             tuple(_steps_after_placeholder(v.deep_trace())) + (step,),
                                             confidence))

    def report_structural(self, kind, loc, ctx, msg, confidence="high"):
        self._record(kind, ctx.lang, ctx.module.path, loc.line, loc.col, loc.end_line or loc.line,
                     [Step(ctx.module.path, loc.line, msg)], None, msg, confidence, message=msg)

    def _record(self, kind, lang, file, line, col, end_line, trace, src, sink_desc, confidence, message=None):
        key = (kind, file, line, col)
        if key in self.findings:
            return
        md = meta(kind)
        sev = md["severity"]
        if src is not None and src.kind == "local":
            from ..rules.catalog import lower
            sev = lower(sev)
            confidence = "medium" if confidence == "high" else confidence
        if message is None:
            message = (f"{md['title']}: data from {src.source} (line {src.line}) reaches {sink_desc}"
                       if src is not None else f"{md['title']}: {sink_desc}")
        self.findings[key] = RawFinding(kind=kind, lang=lang, file=file, line=line, col=col,
                                        end_line=end_line, trace=trace,
                                        source=(src.source if src is not None else None),
                                        sink=sink_desc, confidence=confidence, severity=sev, message=message,
                                        taint_kinds=frozenset([src.kind]) if src is not None else frozenset())


# ====================================================================== helpers
_SIGNING_KEY = re.compile(r"(?i)^(?:secret_key|jwt_secret(?:_key)?|session_secret(?:_key)?|"
                          r"security_password_salt|wtf_csrf_secret_key)$")


def _assigned_key(tg):
    """The name a value is stored under: NAME = ..., obj.name = ..., obj['name'] = ..."""
    if type(tg) is ir.Name:
        return tg.id
    if type(tg) is ir.Attr:
        return tg.name
    if type(tg) is ir.Index and type(tg.index) is ir.Const and isinstance(tg.index.value, str):
        return tg.index.value
    return None


_SECURITY_NAME = re.compile(r"(?i)(token|secret|passw|nonce|salt|otp|csrf|xsrf|session_?id|api_?key|"
                            r"reset_?(code|key|link)|auth_?code|verification_?code|activation_?(code|key))")


def _response_body(rv):
    """The part of a route's return value that becomes the HTML body (None = not HTML)."""
    if rv.items is not None:                    # (body, status, headers) tuple
        return _response_body(rv.items[0]) if rv.items else None
    if rv.fields is not None:                   # dict -> JSON
        return None
    t = (rv.typ or "")
    if t in ("dict", "list", "int", "bool", "float") or "Response" in t or "json" in t.lower():
        return None
    return rv


class FuncRef:
    __slots__ = ("func", "module", "env")

    def __init__(self, func, module, env):
        self.func = func
        self.module = module
        self.env = env

    def __eq__(self, other):
        return isinstance(other, FuncRef) and other.func is self.func

    def __hash__(self):
        return id(self.func)


def join_env(*envs):
    live = [e for e in envs if e is not None]
    if not live:
        return None
    if len(live) == 1:
        return live[0]
    out = dict(live[0])
    for e in live[1:]:
        for k in set(out) | set(e):
            a = out.get(k)
            b = e.get(k)
            if a is b:
                continue
            out[k] = join(a, b)
    return out


def _hashable(v):
    try:
        hash(v)
        return True
    except TypeError:
        return False


def _simple(name):
    name = re.sub(r"<.*>", "", name or "")
    return name.rsplit(".", 1)[-1]


def _const_type(v, lang):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "String" if lang in ("java", "csharp") else "str"
    return None


def _elem_type(typ):
    if not typ:
        return None
    if typ.endswith("[]"):
        return typ[:-2]
    m = re.search(r"<\s*([\w.]+)\s*>", typ)
    if m:
        return m.group(1)
    return None


def _container_kind(av: AV):
    if av.items is not None:
        return "list"
    if av.fields is not None:
        return "map"
    t = av.typ or ""
    if not t:
        return None
    if BUILDER_TYPES.search(t):
        return "builder"
    if MAP_TYPES.search(t) or t in ("dict", "configparser.ConfigParser"):
        return "map"
    if LIST_TYPES.search(t) or t in ("list",):
        return "list"
    return None


def _container_const(av: AV):
    if av.items is not None and all(i.has_const() for i in av.items) and av.elem is None:
        return [i.const for i in av.items]
    if av.fields is not None and av.elem is None:
        return {k: True for k in av.fields}
    return UNKNOWN


def _const_collection(av: AV) -> bool:
    if av.items is not None and av.elem is None and av.items and all(i.has_const() for i in av.items):
        return True
    if av.fields is not None and av.elem is None and av.fields and not av.tainted:
        return True
    if av.has_const() and isinstance(av.const, (list, tuple, set, frozenset)):
        return True
    return False


def _sig(v: AV):
    kinds = tuple(sorted({t.kind for t in v.all_taint()}))
    c = v.const if (v.has_const() and _hashable(v.const) and not isinstance(v.const, FuncRef) and
                    (not isinstance(v.const, str) or len(v.const) < 64)) else None
    shape = ("L", len(v.items)) if v.items is not None else (("M", tuple(sorted(map(str, v.fields))))
                                                          if v.fields is not None else None)
    return (kinds, tuple(sorted(v.sanitized)), c, v.typ, shape, bool(v.elem is not None and v.elem.tainted))


def _retaint(v: AV, ph: Taint) -> AV:
    items = tuple(_retaint(i, ph) for i in v.items) if v.items is not None else None
    fields = {k: _retaint(x, ph) for k, x in v.fields.items()} if v.fields is not None else None
    elem = _retaint(v.elem, ph) if v.elem is not None else None
    taint = frozenset([ph]) if v.taint else frozenset()
    return v.replace(taint=taint, items=items, fields=fields, elem=elem,
                     trace=(Step("", 0, "<param>"),) if v.taint else ())


def _subst(v: AV, bound, file, line, fname) -> AV:
    items = tuple(_subst(i, bound, file, line, fname) for i in v.items) if v.items is not None else None
    fields = {k: _subst(x, bound, file, line, fname) for k, x in v.fields.items()} if v.fields is not None else None
    elem = _subst(v.elem, bound, file, line, fname) if v.elem is not None else None
    taint = frozenset()
    san = v.sanitized
    trace = v.trace
    first = True
    for t in v.taint:
        if t.kind == PARAM:
            i = int(t.source)
            if i < len(bound):
                a = bound[i]
                at = a.all_taint()
                taint |= at
                if at:
                    asan = a.sanitized if a.taint else a._contained_sanitized()
                    san = san | asan
                    if first:
                        trace = tuple(a.deep_trace()) + (Step(file, line, f"returned from {fname}()"),) + \
                            tuple(s for s in v.trace if s.file)
                        first = False
        else:
            taint |= {t}
    return v.replace(taint=taint, sanitized=san if taint else v.sanitized, items=items, fields=fields,
                     elem=elem, trace=trace)


def _steps_after_placeholder(trace):
    return [s for s in trace if s.file]


def _best_source(ts):
    order = {"remote": 0, "weakrand": 1, "file": 2, "local": 3}
    return sorted(ts, key=lambda t: (order.get(t.kind, 9), t.line))[0]


def _arity_filter(pairs, n):
    ok = []
    for fn, m in pairs:
        params = [p for p in fn.params if p.name not in ("self", "cls")] if fn.lang == "python" else fn.params
        req = sum(1 for p in params if p.default is None and not p.name.startswith("*"))
        var = any(p.name.startswith("*") or (p.type or "").endswith("...") for p in params)
        if req <= n and (var or n <= len(params)):
            ok.append((fn, m))
    return ok or pairs


def _flip(op):
    return {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op)


def _absent_from(op, c):
    """For `idx <op> c` with idx = indexOf(..), True when the result means 'not found'."""
    if c == 0:
        return {"<": True, ">=": False}.get(op)
    if c == -1:
        return {">": False, "<=": True}.get(op)
    return None


_SAFE_CLASS = re.compile(r"^(?:\\w|\\d|a-z|A-Z|0-9|_|-|\\-|\s)+$")


def _strict_regex(rx, fname) -> bool:
    """An anchored regex made only of word-ish character classes is an allow-list."""
    if not isinstance(rx, str) or not rx:
        return False
    s = rx
    anchored = (s.startswith("^") or fname in ("fullmatch", "matches")) and (s.endswith("$") or s.endswith("\\z")
                                                                              or fname in ("fullmatch", "matches"))
    if s.startswith("/") and s.rfind("/") > 0:      # /.../flags (JS/PHP)
        s = s[1:s.rfind("/")]
        anchored = s.startswith("^") and s.endswith("$")
    if not anchored:
        return False
    body = s.strip("^$")
    body = re.sub(r"\{\d+(,\d*)?\}|[+*?]", "", body)
    if "." in body.replace("\\.", "") or "|" in body:
        return False
    for cls in re.findall(r"\[([^\]]*)\]", body):
        if not _SAFE_CLASS.match(cls.replace("\\.", "")) and "." not in cls:
            if re.search(r"[/\\<>'\"`;&|$(){}%]", cls.replace("\\-", "").replace("\\w", "").replace("\\d", "")):
                return False
    rest = re.sub(r"\[[^\]]*\]", "", body)
    rest = rest.replace("\\w", "").replace("\\d", "").replace("\\-", "").replace("_", "").replace("-", "")
    rest = re.sub(r"[A-Za-z0-9]", "", rest)
    return rest.strip() == "" or rest.strip() == "()"
