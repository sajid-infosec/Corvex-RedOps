"""JavaScript / TypeScript: Node.js core, Express / Koa / Fastify / NestJS / Next.js, browser DOM,
common database drivers and HTTP clients."""
from __future__ import annotations

import re

from ...analysis.values import Taint
from ..spec import Check, Flagger, LangSpec, Returns, Sanitizer, Sink, Source, StoreSink, arg_const, is_false, is_true

WEB_MODULES = ("express", "koa", "fastify", "@nestjs", "next", "http", "https", "hapi", "@hapi", "restify",
               "polka", "micro", "@koa", "h3", "hono", "itty-router")
WEAK_HASH = {"md5", "md4", "sha1", "sha-1", "ripemd160", "md5-sha1"}
WEAK_CIPHER = re.compile(r"^(des|des-ede|des-ede3|des3|rc2|rc4|bf|blowfish|cast|idea|seed)(-|$)|-ecb$", re.I)


def _last(cs):
    return [cs.args[-1]] if cs.args else []


def _obj_field(v, key):
    if v is not None and v.fields is not None:
        return v.fields.get(key)
    return None


def _opt(cs, key, start=1):
    for a in cs.args[start:]:
        f = _obj_field(a, key)
        if f is not None:
            return f
    return None


def _spawn_pick(cs):
    if not cs.args:
        return []
    sh = _opt(cs, "shell")
    if sh is not None and sh.has_const() and is_true(sh.const):
        return list(cs.args[:2])
    prog = cs.args[0]
    if prog.has_const() and isinstance(prog.const, str) and prog.const.rsplit("/", 1)[-1] in (
            "sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"):
        return cs.args[1:2]
    return [prog]


def _query_string(cs):
    """SQL drivers: only a *string* first argument can be injected (objects/arrays are parameters)."""
    if not cs.args:
        return []
    a = cs.args[0]
    if a.fields is not None:
        q = a.fields.get("sql") or a.fields.get("text") or a.fields.get("query")
        return [q] if q is not None else []
    return [a]


def _nosql_pick(cs):
    if not cs.args:
        return []
    a = cs.args[0]
    rp = cs.recv_path or ""
    modelish = bool(rp) and (rp[:1].isupper() or re.search(r"coll|model|db|repo|users?$", rp, re.I) is not None)
    if a.fields is not None:
        w = a.fields.get("$where")
        out = [w] if w is not None else []
        if modelish:
            # {user: req.body.user}: a parsed JSON body / query string can carry an operator object
            # ({"$ne": null}); values coerced to a string or number first cannot
            for k, v in a.fields.items():
                if k != "$where" and v is not None and v.tainted and v.fields is None and \
                        (v.typ or "") not in _SCALAR_TYPES:
                    out.append(v)
        return out
    if a.typ in ("function",):
        return []
    if modelish:
        return [a]
    return []


_SCALAR_TYPES = {"str", "string", "String", "number", "int", "float", "bool", "boolean"}


def _hash_check(cs):
    v = arg_const(cs, 0)
    if isinstance(v, str) and v.lower() in WEAK_HASH:
        return f"crypto.createHash('{v}') is a broken hash for security use"
    return None


def _cipher_check(cs):
    if cs.method == "createCipher":
        return "crypto.createCipher() derives the key with MD5 and no IV (deprecated)"
    v = arg_const(cs, 0)
    if isinstance(v, str) and WEAK_CIPHER.search(v.strip()):
        return f"crypto.{cs.method}('{v}') uses a broken cipher or ECB mode"
    return None


def _tls_check(cs):
    for a in cs.args:
        for key in ("rejectUnauthorized", "strictSSL"):
            f = _obj_field(a, key)
            if f is not None and f.has_const() and is_false(f.const):
                return f"{key}: false disables TLS certificate verification"
        ag = _obj_field(a, "httpsAgent") or _obj_field(a, "agent")
        if ag is not None and "tls-off" in ag.flags:
            return "HTTPS agent with certificate verification disabled"
    return None


def _cookie_check(cs):
    opts = cs.args[2] if len(cs.args) > 2 else None
    if opts is None or opts.fields is None:
        return "res.cookie() without { secure: true }"
    sec = opts.fields.get("secure")
    if sec is None:
        return "res.cookie() without { secure: true }"
    if sec.has_const() and is_false(sec.const):
        return "res.cookie() with secure: false"
    return None


def _session_cookie(cs):
    opts = cs.args[0] if cs.args else None
    ck = _obj_field(opts, "cookie")
    if ck is not None and ck.fields is not None:
        sec = ck.fields.get("secure")
        if sec is not None and sec.has_const() and is_false(sec.const):
            return "session cookie configured with secure: false"
    return None


def _cors_check(cs):
    opts = cs.args[0] if cs.args else None
    if opts is None:
        return None
    o = _obj_field(opts, "origin")
    c = _obj_field(opts, "credentials")
    if o is not None and c is not None and c.has_const() and is_true(c.const) and \
            o.has_const() and (o.const == "*" or o.const is True):
        return "CORS reflects any origin with credentials allowed"
    return None


def _jwt_check(cs):
    for a in cs.args[2:]:
        al = _obj_field(a, "algorithms")
        if al is not None and al.items is not None:
            for it in al.items:
                if it.has_const() and str(it.const).lower() == "none":
                    return "jwt.verify() accepts alg=none"
    return None


def _acao_pick(cs):
    if len(cs.args) >= 2 and cs.args[0].has_const() and str(cs.args[0].const).lower() == \
            "access-control-allow-origin":
        return [cs.args[1]]
    return []


def _dangerous_html(cs):
    if not cs.args:
        return []
    a = cs.args[0]
    if a.fields is not None:
        return [a.fields.get("__html")]
    return [a]


def _imports_web(m):
    vals = list(m.imports.values())
    return any(v.split("/")[0].split(".")[0] in WEB_MODULES or v.startswith(("@nestjs", "next/")) for v in vals)


def entry_params(interp, f, m):
    out = {}
    h = f.meta.get("handler")
    params = [p for p in f.params if not p.name.startswith("*")]
    if h == "addEventListener" and f.meta.get("route") == "message" and params:
        out[params[0].name] = Taint("remote", "postMessage event", m.path, f.loc.line)
        return out
    if h and params:
        if len(params) >= 2 or params[0].name in ("req", "request", "ctx", "context", "c"):
            out[params[0].name] = Taint("remote", "HTTP request", m.path, f.loc.line)
            return out
    # NestJS: @Get() handlers with @Query()/@Param()/@Body()/@Headers() parameters
    web_dec = {"Get", "Post", "Put", "Delete", "Patch", "All", "Head", "Options"}
    if any(d[0] in web_dec for d in f.decorators if isinstance(d, tuple)):
        for p in f.params:
            names = {a[0] for a in p.annotations}
            if names & {"Query", "Param", "Body", "Headers", "Req", "Request", "Cookies", "UploadedFile"}:
                ptyp = (p.type or "").lower()
                if ptyp in ("number", "boolean"):
                    continue
                out[p.name] = Taint("remote", f"request parameter '{p.name}'", m.path, f.loc.line)
        return out
    # the (req, res[, next]) convention: an HTTP handler whatever framework registers it
    if len(params) >= 2 and params[0].name in ("req", "request") and \
            params[1].name in ("res", "response", "reply", "resp", "h"):
        out[params[0].name] = Taint("remote", "HTTP request", m.path, f.loc.line)
        return out
    # Next.js route handlers / API routes, generic (req, res) handlers in web modules
    exported = f.meta.get("export_default") or f.name in ("GET", "POST", "PUT", "DELETE", "PATCH", "handler")
    if params and params[0].name in ("req", "request") and (exported or _imports_web(m) or "/api/" in m.path):
        out[params[0].name] = Taint("remote", "HTTP request", m.path, f.loc.line)
    return out


RES = ["express.Response", "$res", "$response", "$reply"]
_SERVER_ATTRS = {"session", "user", "app", "signedCookies", "route", "method", "protocol", "secure", "xhr", "fresh",
                 "stale", "locals", "id", "log", "logger", "db", "services", "auth", "isAuthenticated"}


def clean_attr(ctx, obj, attr):
    """Request properties filled by the server (session, authenticated user, app) are not attacker input."""
    return attr in _SERVER_ATTRS and obj.typ == "express.Request"

SPEC = LangSpec(
    lang="javascript",
    value_boolops=True,
    source_objects={
        "location": ("remote", "document.location"), "document.location": ("remote", "document.location"),
        "window.location": ("remote", "window.location"), "document.URL": ("remote", "document.URL"),
        "document.documentURI": ("remote", "document.documentURI"),
        "document.referrer": ("remote", "document.referrer"), "document.cookie": ("remote", "document.cookie"),
        "window.name": ("remote", "window.name"), "document.baseURI": ("remote", "document.baseURI"),
        "process.argv": ("local", "process.argv"), "process.env": ("local", "process.env"),
    },
    sources=[
        Source(["Math.random", "crypto.pseudoRandomBytes"], kind="weakrand", desc="Math.random()"),
        Source(["*.searchParams.get", "*URLSearchParams.get"], desc="URL query parameter",
               when=lambda cs: cs.recv is not None and cs.recv.tainted),
        Source(["readline.question", "prompt"], kind="local", desc="user input"),
    ],
    returns=[
        Returns(["$res.status", "$res.set", "$res.type", "$res.header", "$res.append", "$res.cookie",
                 "express.Response.*", "$reply.code", "$reply.status", "$reply.header", "$reply.type"],
                "express.Response"),
        Returns(["$", "jQuery", "jQuery.*", "$.*"], "jQuery"),
        Returns(["String", "*.toString", "*.trim", "*.toLowerCase", "*.toUpperCase", "*.normalize"], "string"),
        Returns(["mysql.createConnection", "mysql2.createConnection", "mysql.createPool", "mysql2.createPool",
                 "mysql2/promise.createConnection", "mysql2/promise.createPool"], "mysql.Connection"),
        Returns(["pg.Pool", "pg.Client", "new pg.Pool", "new pg.Client"], "pg.Client"),
        Returns(["sqlite3.Database", "new sqlite3.Database", "better-sqlite3", "sqlite.open"], "sqlite.Database"),
        Returns(["crypto.createHash"], "crypto.Hash"),
        Returns(["https.Agent", "new https.Agent"], "https.Agent"),
        Returns(["*.toString", "*.trim", "*.toLowerCase", "*.toUpperCase", "*.slice", "*.substring", "*.replace",
                 "*.concat", "*.padStart", "*.join"], "str"),
    ],
    sanitizers=[
        Sanitizer(["parseInt", "parseFloat", "Number", "Boolean", "Math.floor", "Math.ceil", "Math.round", "Math.abs", "Math.min", "Math.max", "Math.trunc", "Number.parseInt", "Number.parseFloat",
                   "*.length", "Date.parse", "*.getTime", "*.indexOf", "*.includes", "*.startsWith", "*.endsWith",
                   "*.test", "Array.isArray", "isNaN", "Number.isInteger", "*.digest", "uuid.v4", "crypto.randomUUID",
                   "*.localeCompare", "JSON.stringify.length", "bcrypt.*", "*.hasOwnProperty"], clean=True),
        Sanitizer(["escape-html", "escapeHtml", "he.encode", "he.escape", "lodash.escape", "_.escape", "validator.escape",
                   "xss", "xss.filterXSS", "filterXSS", "DOMPurify.sanitize", "dompurify.sanitize", "sanitize-html",
                   "sanitizeHtml", "xss-filters.*", "encodeURIComponent", "encodeURI", "escape", "*.textContent",
                   "htmlEscape", "Handlebars.escapeExpression", "*.escapeHTML"], kinds=("xss",)),
        Sanitizer(["path.basename", "path.posix.basename", "path.win32.basename", "sanitize-filename",
                   "sanitizeFilename"], kinds=("pathtraver",)),
        Sanitizer(["mysql.escape", "mysql2.escape", "*.escape", "SqlString.escape", "sqlstring.escape",
                   "pg-format", "format.literal", "*.escapeLiteral", "*.escapeIdentifier", "$sqltag",
                   "Prisma.sql", "sql-template-strings"], kinds=("sqli",)),
        Sanitizer(["shell-quote.quote", "shellescape", "shell-escape", "shlex.quote"], kinds=("cmdi",)),
        Sanitizer(["validator.toInt", "validator.toFloat", "validator.toBoolean", "validator.toDate"], clean=True),
    ],
    sanitizer_name_rx=r"(?:escape|encode)_?(?:for_?)?html|html_?(?:escape|encode)|sanitize_?html|xss_?(?:clean|filter)",
    clean_calls=["console.*", "Date.now", "*.hasOwnProperty", "*.isArray", "*.has", "*.size", "setTimeout.unref",
                 "crypto.randomBytes", "crypto.randomInt", "crypto.getRandomValues", "*.randomUUID"],
    sinks=[
        # OS command
        Sink(["*child_process.exec", "*child_process.execSync", "shelljs.exec", "$shell.exec", "execa.command",
              "execa.commandSync", "*zx.$"], "cmdi", args=(0,)),
        Sink(["*child_process.spawn", "*child_process.spawnSync", "*child_process.execFile",
              "*child_process.execFileSync", "execa", "execa.execa", "execa.sync"], "cmdi", pick=_spawn_pick),
        # code
        Sink(["eval", "window.eval", "global.eval", "globalThis.eval", "Function", "new Function",
              "vm.runInContext", "vm.runInNewContext", "vm.runInThisContext", "vm.compileFunction", "new vm.Script",
              "vm.Script", "*vm2.VM.run", "safe-eval", "safeEval", "$.globalEval", "jQuery.globalEval"], "codeinj",
             args=None),
        Sink(["setTimeout", "setInterval", "setImmediate", "window.setTimeout", "window.setInterval"], "codeinj",
             args=(0,), when=lambda cs: bool(cs.args) and cs.args[0].typ != "function"),
        Sink(["require"], "codeinj", args=(0,), confidence="medium"),
        # SQL
        Sink(["mysql.Connection.query", "mysql.Connection.execute", "pg.Client.query", "sqlite.Database.all",
              "sqlite.Database.get", "sqlite.Database.run", "sqlite.Database.exec", "sqlite.Database.each",
              "sqlite.Database.prepare", "$db.query", "$db.all", "$db.get", "$db.run", "$db.exec", "$db.each",
              "$db.prepare", "$db.execute", "$conn.query", "$conn.execute", "$connection.query",
              "$connection.execute", "$pool.query", "$pool.execute", "$client.query", "$sequelize.query",
              "$knex.raw", "knex.raw", "*.$queryRawUnsafe", "*.$executeRawUnsafe", "$manager.query",
              "$entitymanager.query", "$datasource.query", "typeorm.DataSource.query", "typeorm.EntityManager.query",
              "typeorm.Repository.query", "typeorm.QueryRunner.query", "typeorm.Connection.query", "$repository.query", "*.whereRaw", "*.orderByRaw",
              "*.havingRaw", "*.joinRaw", "$sql.query", "$database.query", "$database.all", "$database.run",
              "$db.raw"], "sqli", pick=_query_string),
        Sink(["*.find", "*.findOne", "*.findOneAndUpdate", "*.updateOne", "*.updateMany", "*.deleteOne",
              "*.deleteMany", "*.countDocuments", "*.aggregate", "*.where"], "nosqli", pick=_nosql_pick,
             confidence="medium"),
        # files
        Sink(["*fs.readFile", "*fs.readFileSync", "*fs.writeFile", "*fs.writeFileSync", "*fs.appendFile",
              "*fs.appendFileSync", "*fs.createReadStream", "*fs.createWriteStream", "*fs.unlink", "*fs.unlinkSync",
              "*fs.rm", "*fs.rmSync", "*fs.rmdir", "*fs.mkdir", "*fs.readdir", "*fs.readdirSync", "*fs.open",
              "*fs.openSync", "*fs.copyFile", "*fs.rename", "*fs.promises.readFile", "*fs.promises.writeFile",
              "fs/promises.*", "*fs-extra.*", "$fs.readFile", "$fs.readFileSync", "$fs.writeFile",
              "$fs.createReadStream", "*fs.stat", "*fs.statSync", "*fs.access", "*fs.existsSync"],
             "pathtraver", args=(0,)),
        Sink(["express.Response.sendFile", "$res.sendFile", "express.Response.download", "$res.download",
              "$reply.sendFile"], "pathtraver", args=(0,),
             when=lambda cs: not (len(cs.args) > 1 and cs.args[1].fields is not None and "root" in cs.args[1].fields)),
        # XSS: server responses
        Sink(["express.Response.send", "$res.send", "$response.send", "express.Response.end", "$res.end",
              "$res.write", "$response.write", "$response.end"], "xss", args=(0,),
             when=lambda cs: cs.args and cs.args[0].fields is None and cs.args[0].items is None),
        Sink(["*ejs.render", "*pug.compile", "*pug.render", "*handlebars.compile", "*Handlebars.compile",
              "*nunjucks.renderString", "*mustache.render", "*_.template", "*lodash.template", "*doT.template"],
             "ssti", args=(0,)),
        # XSS: DOM
        Sink(["document.write", "document.writeln", "window.document.write"], "xss", args=None),
        Sink(["*.insertAdjacentHTML"], "xss", args=(1,)),
        Sink(["jQuery.html", "jQuery.append", "jQuery.prepend", "jQuery.after", "jQuery.before",
              "jQuery.replaceWith", "jQuery.wrap", "jQuery.wrapAll", "jQuery.parseHTML"], "xss", args=(0,)),
        Sink(["$", "jQuery"], "xss", args=(0,), confidence="medium",
             when=lambda cs: cs.args and cs.args[0].tainted),
        Sink(["$jsx_dangerouslySetInnerHTML"], "xss", pick=_dangerous_html),
        Sink(["$jsx_url_attr"], "xss", args=(0,), confidence="low"),
        Sink(["*.parseFromString"], "xss", args=(0,), confidence="medium"),
        # redirect
        Sink(["express.Response.redirect", "$res.redirect", "$response.redirect", "$reply.redirect",
              "$ctx.redirect", "next/navigation.redirect", "NextResponse.redirect", "Response.redirect"],
             "redirect", pick=_last),
        Sink(["window.open", "location.assign", "location.replace", "window.location.assign",
              "window.location.replace", "document.location.assign"], "redirect", args=(0,)),
        # SSRF
        Sink(["axios", "axios.get", "axios.post", "axios.put", "axios.delete", "axios.patch", "axios.head",
              "axios.request", "fetch", "node-fetch", "got", "got.get", "got.post", "*http.get", "*http.request",
              "*https.get", "*https.request", "request", "request.get", "request.post", "superagent.get",
              "superagent.post", "needle.get", "needle.post", "undici.request", "undici.fetch", "$axios.get",
              "$axios.post", "$http.get", "$httpclient.get"], "ssrf", args=(0,), confidence="medium",
             when=lambda cs: cs.ctx.module.path and not cs.ctx.module.path.endswith((".jsx", ".tsx"))),
        # deserialization / XXE
        Sink(["node-serialize.unserialize", "serialize-to-js.deserialize", "funcster.deepDeserialize",
              "$serialize.unserialize"], "deserialization", args=(0,)),
        Sink(["libxmljs.parseXml", "libxmljs.parseXmlString", "libxmljs2.parseXml", "libxmljs2.parseXmlString"],
             "xxe", args=(0,), when=lambda cs: len(cs.args) > 1 and cs.args[1].fields is not None and
             is_true((cs.args[1].fields.get("noent") or cs.args[1]).const)),
        # weak randomness into tokens
        Sink(["express.Response.cookie", "$res.cookie"], "weakrand", args=(1,), accepts=("weakrand",),
             desc="cookie value"),
        # header / CORS reflection
        Sink(["express.Response.setHeader", "$res.setHeader", "express.Response.header", "$res.header",
              "express.Response.set", "$res.set"], "cors", pick=_acao_pick, confidence="medium"),
        # ReDoS-ish dynamic regex is not flagged (too noisy without length bounds)
    ],
    stores=[
        StoreSink(["*"], "xss", attr="innerHTML", desc="element.innerHTML"),
        StoreSink(["*"], "xss", attr="outerHTML", desc="element.outerHTML"),
        StoreSink(["*"], "xss", attr="srcdoc", desc="iframe.srcdoc"),
        StoreSink(["location", "window.location", "document.location", "window", "document", "$location"],
                  "redirect", attr="href", desc="location.href"),
        StoreSink(["window", "document", "$window", "$document"], "redirect", attr="location", desc="location"),
        StoreSink(["$ctx", "$context"], "xss", attr="body", desc="ctx.body (Koa response)", confidence="medium"),
        StoreSink(["*session*", "$req.session", "*.session"], "trustbound", desc="session store", confidence="medium"),
    ],
    checks=[
        Check(["*crypto.createHash", "crypto.createHash", "$crypto.createHash"], "hash", when=_hash_check),
        Check(["*crypto.createCipheriv", "*crypto.createDecipheriv", "*crypto.createCipher", "crypto.createCipher",
               "crypto.createCipheriv"], "crypto", when=_cipher_check),
        Check(["*"], "tlsverify", when=_tls_check, confidence="high"),
        Check(["express.Response.cookie", "$res.cookie"], "securecookie", when=_cookie_check, confidence="medium"),
        Check(["express-session", "session", "cookie-session"], "securecookie", when=_session_cookie),
        Check(["cors"], "cors", when=_cors_check),
        Check(["jsonwebtoken.verify", "jwt.verify", "$jwt.verify"], "jwt", when=_jwt_check),
    ],
    flaggers=[
        Flagger(["https.Agent", "new https.Agent"], lambda cs: {"tls-off"} if cs.args and _obj_field(
            cs.args[0], "rejectUnauthorized") is not None and is_false(
            _obj_field(cs.args[0], "rejectUnauthorized").const) else None, target="result"),
    ],
    entry_params=entry_params,
    clean_attr=clean_attr,
    entry_typ="express.Request",
)
SPEC.build()
TS_SPEC = SPEC
