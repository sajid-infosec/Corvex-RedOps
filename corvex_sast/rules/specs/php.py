"""PHP: superglobals, core functions, PDO / mysqli, Laravel, Symfony, WordPress, CodeIgniter."""
from __future__ import annotations

import re

from ...analysis.values import Taint
from ..spec import Check, LangSpec, Returns, Sanitizer, Sink, Source, StoreSink, arg_const, is_false

WEAK_CIPHER = re.compile(r"(^|-)(des|des-ede|des-ede3|rc2|rc4|bf|blowfish|cast5|idea|seed)(-|$)|-ecb$", re.I)
REQ = "*Request"


def _last(cs):
    return [cs.args[-1]] if cs.args else []


def _unserialize_pick(cs):
    if len(cs.args) > 1 and cs.args[1].fields is not None:
        ac = cs.args[1].fields.get("allowed_classes")
        if ac is not None and ac.has_const() and is_false(ac.const):
            return []
    return cs.args[:1]


def _leading_const(e):
    """The constant text an expression starts with ('' when it starts with a variable)."""
    t = type(e).__name__
    if t == "Const":
        return e.value if isinstance(e.value, str) else ""
    if t == "BinOp":
        return _leading_const(e.left)
    if t == "Concat":
        parts = getattr(e, "values", None) or getattr(e, "parts", None) or []
        return _leading_const(parts[0]) if parts else ""
    return ""


def _leading_expr(e):
    t = type(e).__name__
    if t == "BinOp":
        return _leading_expr(e.left)
    if t == "Concat":
        parts = getattr(e, "parts", None) or []
        return _leading_expr(parts[0]) if parts else e
    return e


_SCALAR_TYPES = {"int", "integer", "float", "double", "bool", "boolean", "string", "str"}


def _nosql_filter(cs):
    """MongoDB filter written as an array literal: a request value left non-scalar lets the
    attacker inject operators (``?user[$ne]=``). A value cast to a scalar (intval/(int)/...) is
    safe and carries no taint, so it is never picked."""
    if not cs.args:
        return []
    a = cs.args[0]
    if a.fields is None:                       # not an array literal (e.g. Eloquent find($id)): ignore
        return []
    out = []
    w = a.fields.get("$where")
    if w is not None and w.tainted:
        out.append(w)
    for k, v in a.fields.items():
        if k != "$where" and v is not None and v.tainted and v.fields is None and \
                (v.typ or "") not in _SCALAR_TYPES:
            out.append(v)
    return out


def _smarty_string(cs):
    """Smarty only compiles its argument as a template when it is prefixed ``string:`` / ``eval:``."""
    if not cs.args or not cs.arg_exprs:
        return False
    return _leading_const(cs.arg_exprs[0]).lower().startswith(("string:", "eval:"))


def _url_from_input(cs):
    """file_get_contents/fopen fetch URLs too: SSRF unless a fixed host or local path leads the argument."""
    if not cs.args or cs.args[0].has_const():
        return False
    exprs = cs.arg_exprs or []
    if not exprs:
        return True
    lead = _leading_expr(exprs[0])
    if lead is exprs[0] and type(lead).__name__ not in ("Const",):
        return True                                     # the whole argument is one value
    if type(lead).__name__ == "Const":
        txt = lead.value if isinstance(lead.value, str) else ""
        return not txt or re.match(r"^[a-z][\w+.-]*://[^/]*$", txt, re.I) is not None
    try:                                                # DVWA_ROOT . $x : a fixed prefix the attacker cannot set
        lv = cs.interp.eval(lead, cs.env, cs.ctx)
    except Exception:
        return True
    return lv.tainted


def _curl_url(cs):
    if len(cs.args) >= 3:
        opt = cs.arg_exprs[1]
        name = getattr(opt, "id", "") or getattr(opt, "name", "")
        if name == "CURLOPT_URL":
            return [cs.args[2]]
    return []


def _curl_tls(cs):
    if len(cs.args) >= 3:
        opt = cs.arg_exprs[1]
        name = getattr(opt, "id", "") or getattr(opt, "name", "")
        v = cs.args[2].const if cs.args[2].has_const() else None
        if name == "CURLOPT_SSL_VERIFYPEER" and (v is False or v == 0):
            return "CURLOPT_SSL_VERIFYPEER disabled: TLS certificates are not verified"
        if name == "CURLOPT_SSL_VERIFYHOST" and (v is False or v == 0):
            return "CURLOPT_SSL_VERIFYHOST disabled: the server hostname is not verified"
    return None


def _header_redirect(cs):
    if not cs.args:
        return []
    a = cs.args[0]
    e = cs.arg_exprs[0]
    first = None
    if type(e).__name__ == "BinOp":
        first = e.left
        while type(first).__name__ == "BinOp":
            first = first.left
    elif type(e).__name__ == "Concat" and e.parts:
        first = e.parts[0]
    lit = getattr(first, "value", "") if first is not None else ""
    if isinstance(lit, str) and lit.lower().replace(" ", "").startswith("location:"):
        return [a]
    return []


def _xxe_flags(cs):
    for e in cs.arg_exprs[1:]:
        txt = repr(e)
        if "LIBXML_NOENT" in txt or "LIBXML_DTDLOAD" in txt:
            return True
    return False


def _hash_algo(cs):
    v = arg_const(cs, 0)
    if isinstance(v, str) and v.lower() in ("md5", "md4", "md2", "sha1", "crc32"):
        return f"hash('{v}') is a broken hash for security use"
    return None


def _openssl_cipher(cs):
    v = arg_const(cs, 1)
    if isinstance(v, str) and WEAK_CIPHER.search(v):
        return f"openssl_encrypt() with '{v}' uses a broken cipher or ECB mode"
    return None


def _setcookie(cs):
    if len(cs.args) >= 3 and cs.args[2].fields is not None:
        sec = cs.args[2].fields.get("secure")
        if sec is None or (sec.has_const() and is_false(sec.const)):
            return "setcookie() without secure => true"
        return None
    if len(cs.args) < 6:
        return "setcookie() without the secure flag"
    v = cs.args[5]
    if v.has_const() and is_false(v.const):
        return "setcookie() with secure = false"
    return None


def _ini_set(cs):
    k = arg_const(cs, 0)
    v = arg_const(cs, 1)
    if k == "session.cookie_secure" and (is_false(v) or v in ("0", "off", "Off")):
        return "session.cookie_secure disabled"
    if k == "display_errors" and v in (1, "1", "on", "On", True):
        return "display_errors enabled"
    return None


def entry_params(interp, f, m):
    out = {}
    if not f.cls:
        return out
    c = interp.project.find_class(f.cls)
    if c is None:
        return out
    if not any(re.search(r"Controller$", b or "") for b in c.bases):
        return out
    if f.name.startswith("__") or f.is_static:
        return out
    for p in f.params:
        t = (p.type or "").rsplit(".", 1)[-1].lower()
        if t in ("", "string", "mixed", "array"):
            out[p.name] = Taint("remote", f"route parameter ${p.name}", m.path, f.loc.line)
    return out


SPEC = LangSpec(
    lang="php",
    source_objects={
        "_GET": ("remote", "$_GET"), "_POST": ("remote", "$_POST"), "_REQUEST": ("remote", "$_REQUEST"),
        "_COOKIE": ("remote", "$_COOKIE"), "_FILES": ("remote", "$_FILES"), "_SERVER": ("remote", "$_SERVER"),
        "HTTP_RAW_POST_DATA": ("remote", "raw POST body"), "argv": ("local", "$argv"),
    },
    sources=[
        Source(["file_get_contents", "fopen", "stream_get_contents"], desc="php://input",
               when=lambda cs: cs.args and cs.args[0].has_const() and str(cs.args[0].const).startswith("php://input")),
        Source([f"{REQ}.input", f"{REQ}.get", f"{REQ}.query", f"{REQ}.post", f"{REQ}.all", f"{REQ}.cookie",
                f"{REQ}.header", f"{REQ}.route", f"{REQ}.json", f"{REQ}.getContent", f"{REQ}.only", f"{REQ}.except",
                f"{REQ}.string", f"{REQ}.validated", f"{REQ}.safe", f"{REQ}.file", f"{REQ}.fullUrl",
                f"{REQ}.getQueryString", f"{REQ}.getRequestUri", "$request.input", "$request.get", "$request.query",
                "$request.post", "$request.all", "Illuminate.Support.Facades.Request.*", "Request.input",
                "Request.get", "Request.query", "Request.all", "request", "*.query.get", "*.request.get",
                "*.headers.get", "*.cookies.get", "*.attributes.get", "*ParameterBag.get", "*ParameterBag.all",
                "*InputBag.get", "*InputBag.all", "*HeaderBag.get", "get_query_var", "$this.input.get",
                "$this.input.post", "*.input.get", "*.input.post", "*.input.cookie", "*.input.get_post",
                "filter_input"], desc="HTTP request",
               when=lambda cs: cs.method != "request" or not cs.args or True),
        Source(["getenv"], kind="local", desc="environment"),
        Source(["rand", "mt_rand", "uniqid", "lcg_value", "str_shuffle", "array_rand", "mt_srand", "srand"],
               kind="weakrand", desc="non-cryptographic PRNG"),
    ],
    returns=[
        Returns(["new PDO", "PDO"], "PDO"),
        Returns(["new mysqli", "mysqli", "mysqli_connect"], "mysqli"),
        Returns(["new DOMXPath", "DOMXPath"], "DOMXPath"),
        Returns(["new SQLite3", "SQLite3"], "SQLite3"),
        Returns(["*.query", "*.request", "*.headers", "*.cookies"], "ParameterBag"),
    ],
    sanitizers=[
        Sanitizer(["intval", "floatval", "boolval", "abs", "count", "strlen", "is_numeric", "ctype_digit",
                   "ctype_alnum", "md5", "sha1", "hash", "crc32", "password_hash", "password_verify",
                   "*.count", "absint", "is_int", "in_array", "array_key_exists", "isset", "empty", "date",
                   "strtotime", "time", "round", "ceil", "floor", "bin2hex", "random_int", "random_bytes",
                   "*.getClientOriginalExtension"], clean=True),
        Sanitizer(["htmlspecialchars", "htmlentities", "strip_tags", "esc_html", "esc_attr", "esc_url",
                   "esc_js", "esc_textarea", "wp_kses", "wp_kses_post", "e", "Purifier.clean",
                   "HTMLPurifier.purify", "*HTMLPurifier.purify", "Twig.escape", "twig_escape_filter",
                   "json_encode"], kinds=("xss",)),
        Sanitizer(["urlencode", "rawurlencode", "http_build_query"],
                  kinds=("xss", "sqli", "cmdi", "ldapi", "xpathi", "headerinj")),
        Sanitizer(["mysqli_real_escape_string", "mysql_real_escape_string", "mysql_escape_string", "addslashes",
                   "pg_escape_string", "pg_escape_literal", "sqlite_escape_string", "esc_sql", "*.quote",
                   "*.real_escape_string", "*.escape", "*.escapeString", "$wpdb.prepare", "*.prepare.*"],
                  kinds=("sqli",)),
        Sanitizer(["escapeshellarg", "escapeshellcmd"], kinds=("cmdi",)),
        Sanitizer(["basename", "sanitize_file_name"], kinds=("pathtraver", "fileinclusion")),
        Sanitizer(["ldap_escape"], kinds=("ldapi",)),
        Sanitizer(["sanitize_text_field", "sanitize_key", "sanitize_title", "sanitize_email", "sanitize_user"],
                  kinds=("xss", "sqli", "cmdi", "pathtraver", "fileinclusion", "ldapi", "xpathi", "headerinj")),
        Sanitizer(["filter_var"], kinds=("*",), when=lambda cs: len(cs.arg_exprs) > 1 and any(
            k in repr(cs.arg_exprs[1]) for k in ("FILTER_VALIDATE_INT", "FILTER_VALIDATE_FLOAT",
                                                 "FILTER_VALIDATE_BOOL", "FILTER_SANITIZE_NUMBER_INT"))),
    ],
    sanitizer_name_rx=r"(?:escape|encode)_?(?:for_?)?html|html_?(?:escape|encode)|sanitize_?html|xss_?(?:clean|filter)",
    clean_calls=["error_log", "var_dump.__len__", "file_exists.__x", "is_file.__x"],
    sinks=[
        Sink(["mysqli_query", "mysqli_real_query", "mysqli_multi_query", "pg_query", "pg_send_query"], "sqli",
             pick=_last),
        Sink(["mysql_query", "mysql_unbuffered_query", "sqlite_query", "mssql_query", "odbc_exec", "db2_exec",
              "oci_parse"], "sqli", args=(0,), when=lambda cs: True),
        Sink(["PDO.query", "PDO.exec", "PDO.prepare", "mysqli.query", "mysqli.real_query", "mysqli.multi_query",
              "mysqli.prepare", "SQLite3.query", "SQLite3.exec", "SQLite3.querySingle", "SQLite3.prepare",
              "$pdo.query", "$pdo.exec", "$pdo.prepare", "$db.query", "$db.exec", "$db.prepare", "$conn.query",
              "$conn.exec", "$conn.prepare", "$mysqli.query", "$mysqli.prepare", "$connection.query",
              "$connection.exec", "$dbh.query", "$dbh.exec", "$dbh.prepare", "$link.query",
              "$wpdb.query", "$wpdb.get_results", "$wpdb.get_row", "$wpdb.get_var", "$wpdb.get_col",
              "Illuminate.Support.Facades.DB.select", "Illuminate.Support.Facades.DB.statement",
              "Illuminate.Support.Facades.DB.unprepared", "Illuminate.Support.Facades.DB.insert",
              "Illuminate.Support.Facades.DB.update", "Illuminate.Support.Facades.DB.delete",
              "Illuminate.Support.Facades.DB.raw", "Illuminate.Support.Facades.DB.selectOne", "DB.select",
              "DB.statement", "DB.unprepared", "DB.raw", "*.whereRaw", "*.selectRaw", "*.orderByRaw",
              "*.havingRaw", "*.groupByRaw", "*.fromRaw", "*.executeQuery", "*.executeStatement",
              "*.createQuery", "*.createNativeQuery", "$this.db.query"], "sqli", args=(0,)),
        Sink(["system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec", "expect_popen",
              "Symfony.Component.Process.Process.fromShellCommandline"], "cmdi", args=(0,)),
        Sink(["eval", "assert", "create_function"], "codeinj", args=None),
        Sink(["preg_replace"], "codeinj", args=(1,), when=lambda cs: cs.args and cs.args[0].has_const() and
             re.search(r"/[a-zA-Z]*e[a-zA-Z]*$", str(cs.args[0].const) or "") is not None),
        Sink(["call_user_func", "call_user_func_array", "$dynamic_call", "array_map", "usort", "uasort",
              "array_filter", "register_shutdown_function"], "reflection", args=(0,), confidence="medium",
             when=lambda cs: cs.method in ("call_user_func", "call_user_func_array", "$dynamic_call") or
             (cs.args and cs.args[0].has_const() is False and cs.args[0].typ != "function")),
        Sink(["include"], "fileinclusion", args=(0,)),
        Sink(["fopen", "file_get_contents", "file_put_contents", "readfile", "file", "unlink", "opendir", "scandir",
              "mkdir", "rmdir", "copy", "rename", "highlight_file", "show_source", "parse_ini_file",
              "simplexml_load_file", "fpassthru", "glob", "touch", "chmod", "is_file", "file_exists",
              "SplFileObject", "new SplFileObject", "Illuminate.Support.Facades.Storage.get",
              "Illuminate.Support.Facades.Storage.delete", "Storage.get", "Storage.delete", "Storage.download",
              "response.download", "*.download"], "pathtraver", args=(0,),
             when=lambda cs: not (cs.method in ("file_get_contents", "fopen") and cs.args and
                                  cs.args[0].has_const())),
        Sink(["move_uploaded_file"], "pathtraver", args=(1,)),
        Sink(["curl_setopt"], "ssrf", pick=_curl_url, confidence="medium"),
        Sink(["file_get_contents", "fopen"], "ssrf", args=(0,), confidence="medium", when=_url_from_input),
        Sink(["curl_init", "fsockopen", "get_headers", "*Client.get", "*Client.post", "*Client.request",
              "Http.get", "Http.post", "Illuminate.Support.Facades.Http.get", "Illuminate.Support.Facades.Http.post",
              "wp_remote_get", "wp_remote_post"], "ssrf", args=(0,), confidence="medium",
             when=lambda cs: cs.method != "request" or len(cs.args) > 1),
        Sink(["echo", "print", "printf", "vprintf", "exit", "die", "print_r", "wp_die",
              "Illuminate.Support.Facades.Response.make", "response.make", "*.setContent", "new Response",
              "new *.HttpFoundation.Response"], "xss",
             args=None, when=lambda cs: cs.method not in ("print_r",) or len(cs.args) < 2),
        # Laravel's response('<html>') helper: a string body is sent as HTML (arrays become JSON)
        Sink(["response"], "xss", args=(0,), confidence="medium",
             when=lambda cs: bool(cs.args) and cs.args[0].fields is None and cs.args[0].items is None),
        Sink(["header"], "redirect", pick=_header_redirect),
        Sink(["redirect", "Redirect.to", "Redirect.away", "Illuminate.Support.Facades.Redirect.to",
              "Illuminate.Support.Facades.Redirect.away", "*.redirect.to", "*.redirect.away", "wp_redirect",
              "*RedirectResponse", "new RedirectResponse"], "redirect", args=(0,)),
        Sink(["ldap_search", "ldap_list", "ldap_read"], "ldapi", args=(1, 2)),
        Sink(["DOMXPath.query", "DOMXPath.evaluate", "$xpath.query", "$xpath.evaluate", "*.xpath"], "xpathi",
             args=(0,)),
        # template injection (SSTI): request data compiled as a template, not rendered as data
        Sink(["*Environment.createTemplate", "$twig.createTemplate", "twig.createTemplate"], "ssti", args=(0,)),
        Sink(["Illuminate.Support.Facades.Blade.render", "Blade.render", "*Blade.render", "$blade.render",
              "*BladeCompiler.compileString"], "ssti", args=(0,)),
        Sink(["*Smarty.fetch", "*Smarty.display", "$smarty.fetch", "$smarty.display", "smarty.fetch",
              "smarty.display"], "ssti", args=(0,), when=_smarty_string),
        # NoSQL (MongoDB) injection: operator injection through an un-coerced request value / $where JS
        Sink(["*Collection.find", "*Collection.findOne", "*Collection.deleteOne", "*Collection.deleteMany",
              "*Collection.updateOne", "*Collection.updateMany", "*Collection.replaceOne", "*Collection.count",
              "*Collection.countDocuments", "*Collection.aggregate", "$collection.find", "$collection.findOne",
              "$coll.find", "$col.find", "collection.find", "collection.findOne"], "nosqli",
             pick=_nosql_filter, confidence="medium"),
        Sink(["new MongoDB.BSON.Javascript", "*BSON.Javascript"], "nosqli", args=(0,)),
        Sink(["unserialize"], "deserialization", pick=_unserialize_pick),
        Sink(["simplexml_load_string", "*.loadXML", "*.loadHTML", "DOMDocument.loadXML"], "xxe", args=(0,),
             when=_xxe_flags),
        Sink(["mail"], "headerinj", args=(3,), confidence="medium"),
        Sink(["setcookie", "setrawcookie"], "weakrand", args=(1,), accepts=("weakrand",), desc="cookie value"),
    ],
    stores=[
        StoreSink(["_SESSION"], "trustbound", desc="$_SESSION"),
        StoreSink(["_SESSION", "*session*", "*token*"], "weakrand", accepts=("weakrand",), desc="session / token"),
    ],
    checks=[
        Check(["md5", "sha1"], "hash", confidence="medium",
              when=lambda cs: f"{cs.method}() is a broken hash for security use" if cs.args else None),
        Check(["hash", "hash_init", "hash_hmac"], "hash", when=_hash_algo, confidence="medium"),
        Check(["openssl_encrypt", "openssl_decrypt"], "crypto", when=_openssl_cipher),
        Check(["mcrypt_encrypt", "mcrypt_decrypt", "mcrypt_module_open"], "crypto",
              when=lambda cs: "mcrypt is deprecated and uses legacy ciphers"),
        Check(["curl_setopt"], "tlsverify", when=_curl_tls),
        Check(["setcookie"], "securecookie", when=_setcookie, confidence="medium"),
        Check(["ini_set"], "debug", when=_ini_set, confidence="medium"),
    ],
    entry_params=entry_params,
)
SPEC.build()
