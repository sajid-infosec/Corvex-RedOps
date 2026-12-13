"""Python: Flask, Django, FastAPI/Starlette, stdlib and common libraries."""
from __future__ import annotations

import re

from ...analysis.openapi import operation_for
from ...analysis.values import Taint, UNKNOWN
from ..spec import (Check, LangSpec, Returns, Sanitizer, Sink, Source, StoreSink, arg_const, is_false,
                    is_true, kw_const)

ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "api_route", "head", "options", "websocket"}
SHELLS = {"sh", "bash", "zsh", "ksh", "dash", "/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "cmd",
          "cmd.exe", "powershell", "powershell.exe", "pwsh"}
WEAK_HASH = {"md5", "md4", "md2", "sha1", "sha-1", "sha", "ripemd160", "md5-sha1"}


# ---------------------------------------------------------------- helpers
def _shell(cs):
    return is_true(kw_const(cs, "shell", False))


def _subprocess_pick(cs):
    """shell=True: the command string. Otherwise the program name, or every element when the
    program is a shell interpreter (``["sh", "-c", cmd]``)."""
    if not cs.args:
        a = cs.kwargs.get("args")
        if a is None:
            return []
        first = a
    else:
        first = cs.args[0]
    if _shell(cs):
        return [first]
    if first.items is not None and first.items:
        prog = first.items[0]
        if prog.has_const() and isinstance(prog.const, str) and \
                (prog.const.lower() in SHELLS or prog.const.rsplit("/", 1)[-1].lower() in SHELLS):
            return list(first.items[1:]) + ([first.elem] if first.elem is not None else [])
        return [prog]
    if first.has_const():
        return []
    # a string without shell=True is run as a program path
    return [first] if first.items is None and first.fields is None else [first.flatten()]


def _os_exec_pick(cs):
    out = []
    if cs.args:
        out.append(cs.args[0])
    for a in cs.args[1:]:
        if a.items is not None and a.items:
            prog = a.items[0]
            if prog.has_const() and isinstance(prog.const, str) and prog.const.rsplit("/", 1)[-1] in SHELLS:
                out.extend(a.items[1:])
    return out


def _weak_hash_name(v):
    return isinstance(v, str) and v.lower().replace("_", "-") in WEAK_HASH


def _hash_check(cs):
    if is_false(kw_const(cs, "usedforsecurity", True)):
        return None
    m = cs.method.lower()
    if m in ("md5", "sha1", "md4"):
        return f"hashlib.{m}() is a broken hash for security use"
    if m == "new":
        n = arg_const(cs, 0) if cs.args else kw_const(cs, "name")
        if _weak_hash_name(n):
            return f"hashlib.new('{n}') uses a broken hash algorithm"
    return None


def _crypto_mode_check(cs):
    for v in list(cs.args[1:]) + list(cs.kwargs.values()):
        if v.has_const() and v.const in (1, "MODE_ECB"):
            return "AES in ECB mode leaks plaintext patterns"
    for e in list(cs.arg_exprs[1:]) + list(cs.kw_exprs.values()):
        name = getattr(e, "name", None) or getattr(e, "id", None)
        if name == "MODE_ECB":
            return "AES in ECB mode leaks plaintext patterns"
    return None


def _cookie_check(cs):
    sec = kw_const(cs, "secure", None)
    if sec is None and "secure" not in cs.kwargs:
        if len(cs.args) >= 7:
            sec = cs.args[6].const
        else:
            return "set_cookie() without secure=True: the cookie is also sent over plain HTTP"
    if is_false(sec):
        return "set_cookie(secure=False): the cookie is also sent over plain HTTP"
    return None


def _httponly_check(cs):
    h = kw_const(cs, "httponly", None)
    if "httponly" in cs.kwargs and is_false(h):
        return "set_cookie(httponly=False): scripts can read the cookie"
    return None


def _yaml_unsafe(cs):
    ld = cs.kwargs.get("Loader")
    if ld is None and len(cs.args) > 1:
        ld = cs.args[1]
    if ld is None:
        return cs.method in ("load", "load_all")
    name = (ld.typ or "") + str(ld.const if ld.has_const() else "")
    exprs = list(cs.kw_exprs.values()) + list(cs.arg_exprs[1:])
    names = " ".join(_expr_name(e) for e in exprs)
    if re.search(r"Safe|BaseLoader|CSafe", names + name):
        return False
    return True


def _expr_name(e):
    n = getattr(e, "name", None)
    if n:
        return n
    n = getattr(e, "id", None)
    return n or ""


def _verify_false(cs):
    v = kw_const(cs, "verify", None)
    if "verify" in cs.kwargs and is_false(v):
        return "TLS certificate verification disabled (verify=False)"
    return None


def _jwt_check(cs):
    opts = cs.kwargs.get("options")
    if opts is not None and opts.fields is not None:
        vs = opts.fields.get("verify_signature")
        if vs is not None and vs.has_const() and is_false(vs.const):
            return "jwt.decode() with verify_signature=False accepts forged tokens"
    if "verify" in cs.kwargs and is_false(kw_const(cs, "verify", True)):
        return "jwt.decode(verify=False) accepts forged tokens"
    alg = cs.kwargs.get("algorithms")
    if alg is not None and alg.items is not None:
        for it in alg.items:
            if it.has_const() and isinstance(it.const, str) and it.const.lower() == "none":
                return "jwt.decode() accepts alg=none"
    return None


_APP_NAME = re.compile(r"(?:^|[._])app(?:lication)?$")      # app, application, vuln_app, api.app


def _debug_run(cs):
    if is_true(kw_const(cs, "debug", False)):
        return "Flask app.run(debug=True) exposes the interactive debugger"
    return None


def _xxe_parser_unsafe(cs):
    """xml.dom.minidom.parse/parseString(data, parser) with external entities enabled."""
    p = cs.args[1] if len(cs.args) > 1 else cs.kwargs.get("parser")
    return p is not None and "xxe-unsafe" in p.flags


def _lxml_unsafe(cs):
    p = cs.args[1] if len(cs.args) > 1 else cs.kwargs.get("parser")
    return p is not None and "xxe-unsafe" in p.flags


def _body_arg(cs):
    v = cs.args[0] if cs.args else cs.kwargs.get("response")
    if v is None:
        return None
    if v.items is not None:
        return v.items[0] if v.items else None
    if v.fields is not None or "Response" in (v.typ or ""):
        return None
    return v


def _make_response_html(cs):
    for k in ("mimetype", "content_type"):
        v = kw_const(cs, k, None)
        if isinstance(v, str) and not re.search(r"html", v, re.I):
            return False
    return True


# ---------------------------------------------------------- framework entries
def _route_decorator(f):
    for d in f.decorators:
        call = d if type(d).__name__ == "Call" else None
        target = call.func if call is not None else d
        name = getattr(target, "name", None) or getattr(target, "id", None)
        if name in ROUTE_METHODS:
            return call
    return None


def entry_params(interp, f, m):
    out = {}
    op = operation_for(getattr(interp.project, "api_operations", None), m.name, f.name, f.cls)
    if op is not None:                       # dispatched by an OpenAPI operationId (Connexion)
        for p in f.params:
            name = p.name.lstrip("*")
            if name in ("self", "cls") or op.get(name, "").lower() in ("integer", "number", "boolean"):
                continue
            out[p.name] = Taint("remote", f"API operation parameter '{name}'", m.path, f.loc.line)
    imports = set(m.imports.values())
    dec = _route_decorator(f)
    flask = any(q.startswith(("flask", "quart", "sanic")) for q in imports)
    fastapi = any(q.startswith(("fastapi", "starlette", "litestar")) for q in imports)
    django = any(q.startswith(("django", "rest_framework")) for q in imports) or \
        m.path.endswith(("views.py", "viewsets.py", "api.py"))
    if dec is not None:
        route = ""
        if dec.args and type(dec.args[0]).__name__ == "Const" and isinstance(dec.args[0].value, str):
            route = dec.args[0].value
        conv = dict(re.findall(r"<(?:(\w+):)?(\w+)>", route) and
                    [(n, c) for c, n in re.findall(r"<(?:(\w+):)?(\w+)>", route)] or [])
        for p in f.params:
            name = p.name.lstrip("*")
            if name in ("self", "cls"):
                continue
            if flask and name in conv:
                if conv[name] in ("int", "float", "uuid"):
                    continue
                out[p.name] = Taint("remote", f"route parameter <{name}>", m.path, f.loc.line)
            elif fastapi or not flask:
                ann = (p.type or "").lower()
                if ann in ("int", "float", "bool", "uuid", "uuid.uuid", "datetime", "date") or \
                        "request" in ann or "session" in ann or "depends" in str(p.default).lower() or \
                        "backgroundtasks" in ann:
                    continue
                out[p.name] = Taint("remote", f"request parameter '{name}'", m.path, f.loc.line)
    if django or (dec is None and not flask):
        for p in f.params:
            if p.name == "request" and (django or (p.type or "").endswith("Request")):
                out[p.name] = Taint("remote", "HTTP request", m.path, f.loc.line)
    return out


def route_return_xss(f, m=None):
    if f.lang != "python":
        return False
    dec = _route_decorator(f)
    if dec is None:
        return False
    target = dec.func
    obj = getattr(target, "obj", None)
    objname = (getattr(obj, "id", "") or getattr(obj, "name", "") or "").lower()
    # FastAPI/Starlette/Litestar serialise a returned value as JSON; Flask/Quart routes return HTML
    if m is not None:
        imports = set(m.imports.values())
        asgi = any(q.startswith(("fastapi", "starlette", "litestar")) for q in imports)
        wsgi = any(q.startswith(("flask", "quart")) for q in imports)
        if asgi and not wsgi:
            return False
    return f.meta.get("framework") != "fastapi" and "router" not in objname


_STATIC_ATTRS = {"method", "endpoint", "url_rule", "scheme", "blueprint", "is_secure", "is_json", "mimetype",
                 "content_length", "environ", "remote_addr"}


def clean_attr(ctx, obj, attr):
    """Request attributes that carry no attacker-chosen text. ``request.path`` is only attacker
    data when the route has converters (``/files/<path:name>``)."""
    t = obj.typ or ""
    if not t.endswith(("flask.request", "quart.request", "HttpRequest", "Request")):
        return False
    if attr in _STATIC_ATTRS:
        return True
    if attr in ("path", "script_root", "url_root", "host_url", "root_path"):
        f = ctx.func
        dec = _route_decorator(f) if f is not None else None
        if dec is not None and dec.args and type(dec.args[0]).__name__ == "Const" and \
                isinstance(dec.args[0].value, str) and "<" not in dec.args[0].value:
            return True
    return False


# ---------------------------------------------------------------- the spec
REMOTE = "remote"

SPEC = LangSpec(
    lang="python",
    value_boolops=True,
    source_objects={
        "flask.request": (REMOTE, "flask.request"),
        "quart.request": (REMOTE, "quart.request"),
        "bottle.request": (REMOTE, "bottle.request"),
        "werkzeug.wrappers.request": (REMOTE, "request"),
        "sys.argv": ("local", "sys.argv"),
        "os.environ": ("local", "os.environ"),
    },
    sources=[
        Source(["input", "raw_input"], kind="local", desc="input()"),
        Source(["sys.argv"], kind="local", desc="sys.argv"),
        Source(["os.environ.get", "os.getenv"], kind="local", desc="environment variable"),
        Source(["random.random", "random.randint", "random.randrange", "random.choice", "random.choices",
                "random.getrandbits", "random.randbytes", "random.uniform", "random.sample", "random.triangular",
                "random.gauss", "random.normalvariate", "random.Random.*", "numpy.random.*",
                "uuid.uuid1"], kind="weakrand", desc="non-cryptographic random generator"),
        Source(["*.get_json", "*.get_data"], desc="request body", when=lambda cs: cs.recv is not None and
               cs.recv.tainted),
    ],
    returns=[
        Returns(["sqlite3.connect", "sqlite3.Connection"], "sqlite3.Connection"),
        Returns(["sqlite3.Connection.cursor"], "sqlite3.Cursor"),
        Returns(["psycopg2.connect", "psycopg.connect", "pymysql.connect", "MySQLdb.connect",
                 "mysql.connector.connect", "cx_Oracle.connect", "oracledb.connect", "pyodbc.connect"],
                "DBAPIConnection"),
        Returns(["DBAPIConnection.cursor", "*.cursor"], "DBAPICursor"),
        Returns(["sqlalchemy.create_engine"], "sqlalchemy.Engine"),
        Returns(["sqlalchemy.Engine.connect", "sqlalchemy.Engine.begin"], "sqlalchemy.Connection"),
        Returns(["lxml.etree.parse"], "lxml.etree._ElementTree"),
        Returns(["lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree._ElementTree.getroot"], "lxml.etree._Element"),
        Returns(["xml.etree.ElementTree.parse"], "xml.etree.ElementTree.ElementTree"),
        Returns(["xml.etree.ElementTree.ElementTree.getroot", "xml.etree.ElementTree.fromstring"],
                "xml.etree.ElementTree.Element"),
        Returns(["xml.sax.make_parser"], "xml.sax.XMLReader"),
        Returns(["random.Random"], "random.Random"),
        Returns(["random.SystemRandom"], "random.SystemRandom"),
        Returns(["configparser.ConfigParser", "configparser.RawConfigParser", "dict", "collections.OrderedDict",
                 "collections.defaultdict"], "dict"),
        Returns(["list", "collections.deque"], "list"),
        Returns(["flask.make_response", "flask.Response", "flask.jsonify", "flask.redirect"], "flask.Response"),
        Returns(["starlette.responses.*Response", "fastapi.responses.*Response", "django.http.*Response*",
                 "django.shortcuts.redirect"], "http.Response"),
        Returns(["ldap3.Connection"], "ldap3.Connection"),
        Returns(["ldap.initialize"], "ldap.LDAPObject"),
        Returns(["requests.Session", "requests.session"], "requests.Session"),
        Returns(["pymongo.MongoClient"], "pymongo.MongoClient"),
        Returns(["pymongo.MongoClient.*"], "pymongo.Database"),
        Returns(["pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"], "pathlib.Path"),
        Returns(["str", "*.decode", "*.format", "*.join", "*.strip", "*.lower", "*.upper", "*.replace"], "str"),
    ],
    sanitizers=[
        Sanitizer(["int", "float", "bool", "complex", "len", "hash", "ord", "abs", "round", "uuid.UUID",
                   "decimal.Decimal", "ipaddress.ip_address", "ipaddress.ip_network", "datetime.date.fromisoformat",
                   "datetime.datetime.fromisoformat", "*.hexdigest", "*.digest", "hmac.compare_digest",
                   "secrets.compare_digest", "*.isdigit", "*.isnumeric", "*.isalnum"], clean=True),
        Sanitizer(["html.escape", "markupsafe.escape", "flask.escape", "cgi.escape", "jinja2.escape",
                   "django.utils.html.escape", "django.utils.html.strip_tags", "django.utils.html.format_html",
                   "bleach.clean", "xml.sax.saxutils.escape", "xml.sax.saxutils.quoteattr",
                   "markupsafe.Markup.escape", "werkzeug.utils.escape", "nh3.clean"], kinds=("xss",)),
        Sanitizer(["shlex.quote", "pipes.quote", "shlex.join"], kinds=("cmdi",)),
        Sanitizer(["os.path.basename", "ntpath.basename", "posixpath.basename", "werkzeug.utils.secure_filename",
                   "werkzeug.secure_filename"], kinds=("pathtraver", "cmdi")),
        Sanitizer(["urllib.parse.quote", "urllib.parse.quote_plus", "urllib.quote", "urllib.parse.urlencode"],
                  kinds=("xss", "sqli", "cmdi", "ldapi", "xpathi", "loginj", "headerinj", "nosqli", "codeinj")),
        Sanitizer(["ldap3.utils.conv.escape_filter_chars", "ldap.filter.escape_filter_chars",
                   "ldap3.utils.dn.escape_rdn", "ldap.dn.escape_dn_chars"], kinds=("ldapi",)),
        Sanitizer(["json.dumps"], kinds=("cmdi", "sqli", "ldapi", "xpathi", "codeinj")),
        Sanitizer(["flask.jsonify", "jsonify"], kinds=("xss",)),
        Sanitizer(["flask.render_template", "quart.render_template", "django.shortcuts.render",
                   "django.template.loader.render_to_string", "fastapi.templating.Jinja2Templates.TemplateResponse",
                   "*.TemplateResponse"], kinds=("xss",)),
        Sanitizer(["flask.url_for", "url_for", "django.urls.reverse", "reverse"], clean=True),
        Sanitizer(["os.path.normpath"], kinds=(), when=lambda cs: False),
    ],
    sanitizer_name_rx=r"(?:escape|encode)_?(?:for_?)?html|html_?(?:escape|encode)|sanitize_?html|"
                      r"xss_?(?:clean|filter|escape)|strip_?tags|escape_?xml",
    sanitizer_name_kinds=("xss",),
    clean_calls=["isinstance", "issubclass", "hasattr", "callable", "id", "type", "*.startswith",
                 "*.endswith", "*.count", "*.find", "*.rfind", "*.index", "*.isalpha", "*.islower", "*.isupper",
                 "*.isspace", "time.*", "uuid.uuid4", "secrets.*", "os.urandom", "random.SystemRandom.*",
                 "logging.getLogger", "*.fetchone", "*.fetchall",
                 "*.rowcount", "re.compile", "*.cookies.get.__len__", "platform.system", "os.getpid",
                 "*.has_key", "*.keys.__len__"],
    sinks=[
        # ----------------------------------------------------------------- cmdi
        Sink(["os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4", "commands.getoutput",
              "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput",
              "platform.popen", "pty.spawn"], "cmdi", args=(0,), kwargs=("cmd", "command")),
        Sink(["subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
              "subprocess.Popen", "asyncio.create_subprocess_shell"], "cmdi", pick=_subprocess_pick),
        Sink(["os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve", "os.execvp",
              "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv", "os.spawnve", "os.spawnvp",
              "os.posix_spawn", "os.posix_spawnp"], "cmdi", pick=_os_exec_pick),
        # ------------------------------------------------------------- codeinj
        Sink(["eval", "exec", "compile", "execfile", "builtins.eval", "builtins.exec"], "codeinj", args=(0,),
             kwargs=("source",)),
        Sink(["importlib.import_module", "__import__"], "reflection", args=(0,), kwargs=("name",),
             confidence="medium"),
        # ---------------------------------------------------------------- sqli
        Sink(["sqlite3.Cursor.execute", "sqlite3.Cursor.executemany", "sqlite3.Cursor.executescript",
              "sqlite3.Connection.execute", "sqlite3.Connection.executemany", "sqlite3.Connection.executescript",
              "DBAPICursor.execute", "DBAPICursor.executemany", "DBAPIConnection.execute",
              "sqlalchemy.Connection.execute", "sqlalchemy.Engine.execute", "sqlalchemy.text",
              "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text", "$cur.execute", "$cursor.execute",
              "$cur.executemany", "$cursor.executemany", "$cursor.executescript", "$c.execute", "$conn.execute",
              "$connection.execute", "$db.execute", "$cnx.execute", "$session.execute", "$engine.execute",
              "pandas.read_sql", "pandas.read_sql_query", "*.objects.raw", "*.raw",
              "django.db.models.expressions.RawSQL", "*.extra"], "sqli", args=(0,),
             kwargs=("sql", "statement", "query", "where", "select"),
             when=lambda cs: not (cs.method in ("raw", "extra") and cs.recv is not None and
                                  "objects" not in (cs.recv.typ or "") and cs.qual is None and
                                  not (cs.recv_path or "").endswith("objects"))),
        Sink(["pymongo.Database.*.find", "*.collection.find", "$collection.find", "$coll.find", "$col.find",
              "$collection.find_one", "$coll.find_one", "$users.find_one", "$collection.delete_many",
              "$collection.update_one", "$collection.aggregate", "$db.*"], "nosqli", args=(0,),
             when=lambda cs: cs.args and cs.args[0].fields is None and cs.args[0].tainted, confidence="medium"),
        # ---------------------------------------------------------- path traversal
        Sink(["open", "io.open", "codecs.open", "os.open", "builtins.open", "aiofiles.open", "os.remove",
              "os.unlink", "os.rmdir", "os.removedirs", "os.mkdir", "os.makedirs", "os.listdir", "os.scandir",
              "os.chmod", "os.chown", "os.truncate", "shutil.rmtree", "shutil.copy", "shutil.copyfile",
              "shutil.copy2", "shutil.copytree", "shutil.move", "flask.send_file", "send_file",
              "tarfile.open", "zipfile.ZipFile", "pathlib.Path.open", "fileinput.input", "linecache.getline",
              "numpy.load", "numpy.loadtxt", "pandas.read_csv", "pandas.read_excel", "django.http.FileResponse"],
             "pathtraver", args=(0,), kwargs=("file", "path", "filename", "path_or_buf", "filename_or_fp")),
        Sink(["os.rename", "os.replace", "os.link", "os.symlink"], "pathtraver", args=(0, 1)),
        Sink(["os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.path.getmtime",
              "os.path.islink", "os.stat", "os.lstat", "os.access"], "pathtraver", args=(0,), confidence="medium"),
        Sink(["pathlib.Path.read_text", "pathlib.Path.read_bytes", "pathlib.Path.write_text",
              "pathlib.Path.write_bytes", "pathlib.Path.unlink", "pathlib.Path.open", "pathlib.Path.mkdir",
              "pathlib.Path.rmdir", "pathlib.Path.touch", "pathlib.Path.exists", "pathlib.Path.is_file",
              "pathlib.Path.is_dir", "pathlib.Path.stat", "pathlib.Path.iterdir", "pathlib.Path.glob",
              "pathlib.Path.rename", "pathlib.Path.replace"], "pathtraver", args=(), receiver=True),
        # ----------------------------------------------------------------- ssrf
        Sink(["requests.get", "requests.post", "requests.put", "requests.delete", "requests.head",
              "requests.patch", "requests.options", "requests.Session.get", "requests.Session.post",
              "requests.Session.put", "requests.Session.delete", "requests.Session.request", "httpx.get",
              "httpx.post", "httpx.put", "httpx.delete", "httpx.head", "httpx.stream", "httpx.Client.get",
              "httpx.AsyncClient.get", "urllib.request.urlopen", "urllib.request.Request", "urllib.urlopen",
              "urllib2.urlopen", "urllib3.PoolManager.request", "aiohttp.ClientSession.get",
              "aiohttp.ClientSession.post", "pycurl.Curl.setopt", "http.client.HTTPConnection",
              "http.client.HTTPSConnection", "socket.create_connection"], "ssrf", args=(0,),
             kwargs=("url", "host")),
        Sink(["requests.request", "httpx.request"], "ssrf", args=(1,), kwargs=("url",)),
        # ------------------------------------------------------------- redirect
        Sink(["flask.redirect", "redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect",
              "django.http.HttpResponseRedirect", "django.http.HttpResponsePermanentRedirect",
              "starlette.responses.RedirectResponse", "fastapi.responses.RedirectResponse",
              "quart.redirect", "bottle.redirect"], "redirect", args=(0,), kwargs=("location", "url", "to")),
        # ------------------------------------------------------------------ xss
        Sink(["flask.make_response", "make_response"], "xss", pick=lambda cs: [_body_arg(cs)],
             when=_make_response_html),
        Sink(["flask.Response", "werkzeug.wrappers.Response",
              "django.http.HttpResponse", "starlette.responses.HTMLResponse", "fastapi.responses.HTMLResponse",
              "markupsafe.Markup", "flask.Markup", "jinja2.Markup", "django.utils.safestring.mark_safe",
              "django.utils.safestring.SafeString", "mark_safe"], "xss", args=(0,),
             kwargs=("response", "content", "body"), when=_make_response_html),
        Sink(["flask.render_template_string", "render_template_string", "jinja2.Template",
              "jinja2.Environment.from_string", "mako.template.Template", "django.template.Template",
              "tornado.template.Template"], "ssti", args=(0,), kwargs=("source",)),
        # --------------------------------------------------------- deserialization
        Sink(["pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads", "dill.loads",
              "dill.load", "marshal.loads", "marshal.load", "shelve.open", "jsonpickle.decode",
              "pandas.read_pickle", "torch.load", "joblib.load", "yaml.unsafe_load", "yaml.unsafe_load_all",
              "pickle.Unpickler"], "deserialization", args=(0,), kwargs=("data", "file", "string")),
        Sink(["yaml.load", "yaml.load_all"], "deserialization", args=(0,), kwargs=("stream",), when=_yaml_unsafe),
        # ---------------------------------------------------------- xpath / ldap
        Sink(["lxml.etree.XPath", "lxml.etree.XPathEvaluator", "lxml.etree.ETXPath", "*.xpath",
              "elementpath.select", "elementpath.iter_select", "elementpath.Selector", "lxml.etree._Element.xpath",
              "lxml.etree._ElementTree.xpath"], "xpathi", args=(0,), kwargs=("_path", "path"),
             when=lambda cs: cs.method != "select" and cs.method != "iter_select"),
        Sink(["elementpath.select", "elementpath.iter_select"], "xpathi", args=(1,), kwargs=("path",)),
        Sink(["ldap3.Connection.search", "$conn.search", "$connection.search", "$ldap.search",
              "$ldap_conn.search"], "ldapi", args=(1,), kwargs=("search_filter",)),
        Sink(["ldap.LDAPObject.search_s", "ldap.LDAPObject.search", "ldap.LDAPObject.search_st",
              "ldap.LDAPObject.search_ext_s", "$l.search_s", "$conn.search_s", "$ldap_conn.search_s"],
             "ldapi", args=(2,), kwargs=("filterstr",)),
        # ------------------------------------------------------------------ xxe
        Sink(["xml.dom.minidom.parseString", "xml.dom.minidom.parse", "xml.dom.pulldom.parseString",
              "xml.dom.pulldom.parse", "xml.sax.parseString", "xml.sax.parse"], "xxe", args=(0,),
             when=_xxe_parser_unsafe),
        Sink(["lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML", "lxml.etree.XMLID",
              "lxml.etree.iterparse"], "xxe", args=(0,), when=_lxml_unsafe),
        Sink(["xml.sax.XMLReader.parse", "*.parse"], "xxe", args=(0,),
             when=lambda cs: cs.recv is not None and "xxe-unsafe" in cs.recv.flags),
        # -------------------------------------------------------------- weakrand
        Sink(["*.set_cookie"], "weakrand", args=(1,), kwargs=("value",), accepts=("weakrand",),
             desc="cookie value"),
        # ---------------------------------------------------------------- loginj
        Sink(["logging.info", "logging.warning", "logging.error", "logging.debug", "logging.critical",
              "logging.exception", "logging.Logger.info", "logging.Logger.warning", "logging.Logger.error",
              "$logger.info", "$logger.warning", "$logger.error", "$log.info", "$log.warning", "$log.error",
              "$logger.debug", "$log.debug"], "loginj", args=(0,), confidence="medium",
             when=lambda cs: cs.args and not cs.args[0].has_const()),
    ],
    stores=[
        StoreSink(["flask.session", "quart.session", "$session"], "trustbound",
                  desc="server-side session attribute",
                  confidence="high"),
        StoreSink(["*session*", "*Session*", "$*session*"], "weakrand", accepts=("weakrand",),
                  desc="session / remember-me store"),
    ],
    checks=[
        Check(["hashlib.md5", "hashlib.sha1", "hashlib.md4", "hashlib.new"], "hash", when=_hash_check),
        Check(["Crypto.Hash.MD5.new", "Crypto.Hash.SHA.new", "Crypto.Hash.SHA1.new", "Crypto.Hash.MD4.new",
               "Cryptodome.Hash.MD5.new", "Cryptodome.Hash.SHA1.new", "cryptography.hazmat.primitives.hashes.MD5",
               "cryptography.hazmat.primitives.hashes.SHA1"], "hash",
              when=lambda cs: "MD5/SHA-1 is a broken hash for security use"),
        Check(["Crypto.Cipher.DES.new", "Crypto.Cipher.DES3.new", "Crypto.Cipher.ARC2.new", "Crypto.Cipher.ARC4.new",
               "Crypto.Cipher.Blowfish.new", "Crypto.Cipher.XOR.new", "Cryptodome.Cipher.DES.new",
               "Cryptodome.Cipher.DES3.new", "Cryptodome.Cipher.ARC4.new", "Cryptodome.Cipher.Blowfish.new",
               "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
               "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
               "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
               "cryptography.hazmat.primitives.ciphers.algorithms.IDEA",
               "cryptography.hazmat.primitives.ciphers.algorithms.CAST5",
               "cryptography.hazmat.primitives.ciphers.algorithms.SEED", "pyDes.des", "pyDes.triple_des"],
              "crypto", when=lambda cs: f"{cs.qual or cs.method} is a broken / legacy cipher"),
        Check(["Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"], "crypto", when=_crypto_mode_check),
        Check(["cryptography.hazmat.primitives.ciphers.modes.ECB"], "crypto",
              when=lambda cs: "ECB mode leaks plaintext patterns"),
        Check(["*.set_cookie"], "securecookie", when=_cookie_check),
        Check(["*.set_cookie"], "httponly", when=_httponly_check),
        Check(["requests.get", "requests.post", "requests.put", "requests.delete", "requests.head",
               "requests.patch", "requests.request", "requests.Session.get", "requests.Session.post",
               "requests.Session.request", "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient",
               "httpx.request"], "tlsverify", when=_verify_false),
        Check(["ssl._create_unverified_context", "ssl._create_stdlib_context"], "tlsverify",
              when=lambda cs: "ssl context without certificate verification"),
        Check(["jwt.decode"], "jwt", when=_jwt_check),
        Check(["*.run"], "debug", when=lambda cs: _debug_run(cs) if (cs.recv is not None and
                                                                   re.search(r"flask|connexion|quart",
                                                                             (cs.recv.typ or "").lower())) or
              _APP_NAME.search(cs.recv_path or "") else None, confidence="medium"),
    ],
    entry_params=entry_params,
    route_return_xss=route_return_xss,
    clean_attr=clean_attr,
    engine_kinds=("hardcodedkey",),
)


# -------------------------------------------------------------- parser flags
def _post_build(spec):
    return spec


SPEC.build()


# ------------------------------------------------------------- flag models
from ..spec import Flagger  # noqa: E402


def _sax_feature(cs):
    if len(cs.args) >= 2:
        feat = cs.arg_exprs[0]
        name = getattr(feat, "name", None) or getattr(feat, "id", None) or ""
        fv = cs.args[0].const if cs.args[0].has_const() else ""
        if (name in ("feature_external_ges", "feature_external_pes") or
                (isinstance(fv, str) and "external-general-entities" in fv)) and is_true(cs.args[1].const):
            return {"xxe-unsafe"}
    return None


def _lxml_parser(cs):
    if is_true(kw_const(cs, "resolve_entities", False)) or is_true(kw_const(cs, "load_dtd", False)) or \
            is_false(kw_const(cs, "no_network", True)):
        return {"xxe-unsafe"}
    return None


def _parsed(cs):
    if cs.arg_exprs:
        p = cs.interp.path(cs.arg_exprs[0])
        if p:
            return {"parsed:" + p}
    return None


SPEC.flaggers = [
    Flagger(["xml.sax.XMLReader.setFeature", "*.setFeature"], _sax_feature, target="recv"),
    Flagger(["lxml.etree.XMLParser", "lxml.etree.XMLPullParser"], _lxml_parser, target="result"),
    Flagger(["urllib.parse.urlparse", "urllib.parse.urlsplit", "urlparse.urlparse", "urllib.parse.urljoin"],
            _parsed, target="result"),
]
SPEC.build()
