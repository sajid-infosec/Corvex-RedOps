"""A deliberately vulnerable WSGI app (with secure twins) for benchmarking the
Corvex-RedOps web DAST engine. Served on loopback; no framework, stdlib only.

Each route is labelled in ``LABELS`` with the vulnerability class it exposes
(or CLEAN for a secure twin). The benchmark harness crawls and scans the app and
scores findings against these labels.

Nothing here touches the real filesystem or runs real commands: "command
execution" and "file read" are simulated by returning canned markers, and
"sleep" is a real time.sleep so the time-based detectors can measure it.
"""
from __future__ import annotations

import html
import re
import time
import urllib.parse

# ---- expected labels: path -> set of finding categories that SHOULD be found ----
# categories use the engine's own vocabulary (owasp id or detector class keywords)
VULN = {
    "/sqli_error": {"sqli"},
    "/sqli_bool": {"sqli"},
    "/sqli_time": {"sqli"},
    "/xss": {"xss"},
    "/path": {"path-traversal"},
    "/ssti": {"ssti"},
    "/cmd": {"cmd-injection"},
    "/nosqli": {"nosqli"},
    "/ldap": {"ldap"},
    "/redirect": {"open-redirect"},
    "/crlf": {"crlf"},
    "/code": {"code-injection"},
}
CLEAN = {"/xss_safe", "/sqli_safe", "/redirect_safe", "/search"}


def _page(body: str, links: bool = False) -> bytes:
    nav = ""
    return (f"<!doctype html><html><head><title>bench</title></head><body>{body}</body></html>").encode()


def _q(environ) -> dict:
    return dict(urllib.parse.parse_qsl(environ.get("QUERY_STRING", "")))


def _form(environ) -> dict:
    try:
        size = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        size = 0
    body = environ["wsgi.input"].read(size).decode("utf-8", "replace") if size else ""
    return dict(urllib.parse.parse_qsl(body))


# --------------------------------------------------------------------------- app
def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    q = _q(environ)
    method = environ.get("REQUEST_METHOD", "GET")
    headers = [("Content-Type", "text/html"), ("Server", "Apache/2.4.29 (Ubuntu)")]

    def respond(status, body, extra=None):
        hs = list(headers)
        if extra:
            hs += extra
        start_response(status, hs)
        return [body if isinstance(body, bytes) else body.encode()]

    # ---------------- index: links every route so the crawler finds params ----
    if path == "/" or path == "/index":
        links = "".join(
            f'<a href="{u}">{u}</a><br>' for u in [
                "/sqli_error?id=1", "/sqli_bool?id=1", "/sqli_time?id=1", "/sqli_safe?id=1",
                "/xss?name=bob", "/xss_safe?name=bob", "/path?file=readme.txt",
                "/ssti?name=bob", "/cmd?host=localhost", "/nosqli?user=bob", "/ldap?user=bob",
                "/code?expr=1", "/redirect?url=/home", "/redirect_safe?url=/home",
                "/crlf?lang=en", "/search?q=test", "/cors", "/errorpage", "/secret?token=abc123",
                "/setcookie", "/api/orders?id=1", "/api/admin"])
        form = ('<form action="/search" method="POST">'
                '<input name="q"><input name="category"></form>')
        # index deliberately ships NO security headers (CSP/X-Frame-Options/HSTS)
        return respond("200 OK", _page(links + form))

    # ---------------- SQL injection (error-based) -----------------------------
    if path == "/sqli_error":
        v = q.get("id", "")
        if "'" in v or '"' in v or "\\" in v:
            return respond("200 OK", _page(
                "Database error: You have an error in your SQL syntax; check the manual "
                "that corresponds to your MySQL server version near '" + html.escape(v) + "'"))
        return respond("200 OK", _page(f"item {html.escape(v)}"))

    # ---------------- SQL injection (boolean-blind) ---------------------------
    if path == "/sqli_bool":
        v = q.get("id", "1")
        # emulate: WHERE id=<v> — a TRUE tautology returns the row, FALSE returns nothing
        truthy = _sql_truth(v)
        if truthy:
            return respond("200 OK", _page("Product: Widget XL — in stock, price 42, sku ABCD1234"))
        return respond("200 OK", _page("No such product."))

    # ---------------- SQL injection (time-blind) ------------------------------
    if path == "/sqli_time":
        v = q.get("id", "1").lower()
        _sql_sleep(v)                      # only SQL sleep syntax, not shell
        return respond("200 OK", _page("ok"))

    # ---------------- reflected XSS (vuln) ------------------------------------
    if path == "/xss":
        name = q.get("name", "")
        return respond("200 OK", _page(f"<h1>Hello {name}</h1>"))     # unescaped

    if path == "/xss_safe":
        name = q.get("name", "")
        return respond("200 OK", _page(f"<h1>Hello {html.escape(name)}</h1>"))

    # ---------------- path traversal ------------------------------------------
    if path == "/path":
        f = q.get("file", "")
        if "../" in f or "..\\" in f or "etc/passwd" in f or "%2e%2e" in f.lower():
            return respond("200 OK", _page(
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"))
        return respond("200 OK", _page(f"contents of {html.escape(f)}"))

    # ---------------- SSTI ----------------------------------------------------
    if path == "/ssti":
        name = q.get("name", "")
        return respond("200 OK", _page(f"<h1>Hi {_ssti_eval(name)}</h1>"))

    # ---------------- OS command injection (time-based) -----------------------
    if path == "/cmd":
        host = q.get("host", "")
        _shell_sleep(host)                 # only shell command syntax, not SQL/SSI
        return respond("200 OK", _page("ping sent"))

    # ---------------- NoSQL injection (error-based) ---------------------------
    if path == "/nosqli":
        u = q.get("user", "")
        if any(s in u for s in ("$gt", "$ne", "[$", "{$", "';return")):
            return respond("200 OK", _page(
                "MongoError: unknown operator in expression; SyntaxError: Unexpected token in JSON"))
        return respond("200 OK", _page(f"user {html.escape(u)}"))

    # ---------------- LDAP injection (error-based) ----------------------------
    if path == "/ldap":
        u = q.get("user", "")
        if "*" in u or ")(" in u or "|" in u:
            return respond("200 OK", _page(
                "javax.naming.directory.InvalidSearchFilterException: invalid attribute description"))
        return respond("200 OK", _page(f"user {html.escape(u)}"))

    # ---------------- code / EL injection (error or eval) ---------------------
    if path == "/code":
        e = q.get("expr", "")
        if "phpinfo" in e:
            return respond("200 OK", _page("<title>phpinfo()</title> PHP Version 7.2.24"))
        if "print(93*93)" in e or "93*93" in e:
            return respond("200 OK", _page("result: 8649"))
        return respond("200 OK", _page(f"expr {html.escape(e)}"))

    # ---------------- open redirect -------------------------------------------
    if path == "/redirect":
        url = q.get("url", "/")
        return respond("302 Found", _page("redirecting"), extra=[("Location", url)])

    if path == "/redirect_safe":
        url = q.get("url", "/")
        # genuinely safe control: only a same-site path (single leading slash + word
        # char, no backslashes, encoded slashes, schemes or control bytes). Anything
        # else collapses to "/" so no attacker-controlled host can reach the Location.
        safe = url if re.fullmatch(r"/[A-Za-z0-9][\w/\-.?=&]*", url or "") else "/"
        return respond("302 Found", _page("redirecting"), extra=[("Location", safe)])

    # ---------------- CRLF / header injection ---------------------------------
    if path == "/crlf":
        lang = q.get("lang", "en")
        # vulnerable: reflect raw bytes into a response header (wsgiref rejects \n,
        # so emulate the split by parsing an injected 'header:value' marker)
        extra = []
        if "\r\n" in lang or "\n" in lang:
            for line in lang.splitlines()[1:]:
                if ":" in line:
                    k, _, val = line.partition(":")
                    extra.append((k.strip(), val.strip()))
        else:
            extra.append(("Content-Language", lang))
        try:
            return respond("200 OK", _page("lang set"), extra=extra)
        except Exception:
            return respond("200 OK", _page("lang set"))

    # ---------------- SQLi secure twin ----------------------------------------
    if path == "/sqli_safe":
        v = q.get("id", "1")
        return respond("200 OK", _page("Product: Widget XL"))   # parameterized: constant, never errors

    # ---------------- search (clean, echo escaped) ----------------------------
    if path == "/search":
        v = (q.get("q") or _form(environ).get("q", "")) if method == "GET" else _form(environ).get("q", "")
        return respond("200 OK", _page(f"results for {html.escape(v)}"))

    # ---------------- CORS misconfig ------------------------------------------
    if path == "/cors":
        origin = environ.get("HTTP_ORIGIN", "https://evil.example")
        return respond("200 OK", _page('{"data":"ok"}'),
                       extra=[("Access-Control-Allow-Origin", origin),
                              ("Access-Control-Allow-Credentials", "true"),
                              ("Content-Type", "application/json")])

    # ---------------- verbose error / stack trace -----------------------------
    if path == "/errorpage":
        return respond("500 Internal Server Error", _page(
            "Traceback (most recent call last):<br>"
            '  File "/app/views.py", line 42, in handler<br>'
            "    raise ValueError(user_input)<br>ValueError: boom"))

    # ---------------- cookie without flags ------------------------------------
    if path == "/setcookie":
        return respond("200 OK", _page("logged in"),
                       extra=[("Set-Cookie", "session=abc123; Path=/")])   # no Secure/HttpOnly

    # ---------------- sensitive token in URL ----------------------------------
    if path == "/secret":
        return respond("200 OK", _page(f"token {html.escape(q.get('token',''))} accepted"))

    # ---------------- authz: BOLA/IDOR (returns any object regardless of auth)-
    if path == "/api/orders":
        oid = q.get("id", "1")
        return respond("200 OK", _page(f'{{"order_id":{oid!r},"owner":"alice","total":123}}'),
                       extra=[("Content-Type", "application/json")])

    # ---------------- authz: BFLA (admin reachable by anyone) ------------------
    if path == "/api/admin":
        return respond("200 OK", _page('{"users":["alice","bob"],"role":"admin-panel"}'),
                       extra=[("Content-Type", "application/json")])

    return respond("404 Not Found", _page("not found"))


# --------------------------------------------------------------------------- helpers
def _sql_truth(v: str) -> bool:
    """Emulate a boolean WHERE clause. '1' baseline true; '1 AND 1=1' true; '1 AND 1=2' false."""
    s = v.replace(" ", "").lower()
    if "1=2" in s or "'1'='2'" in s or "and0" in s:
        return False
    if "1=1" in s or "'1'='1'" in s or s == "1" or "or1=1" in s:
        return True
    return True            # default row exists


def _sql_sleep(v: str) -> None:
    """Sleep only for SQL time-injection syntax: SLEEP(n) or pg_sleep(n)."""
    import re
    m = re.search(r"(?:sleep|pg_sleep|waitfor delay)\s*\(?\s*'?(\d+)", v.lower())
    if m:
        time.sleep(min(int(m.group(1)), 5))


def _shell_sleep(v: str) -> None:
    """Sleep only for shell command-injection syntax: ;sleep n / `sleep n` / &&sleep n / |sleep n."""
    import re
    if re.search(r"(?:[;&|`]|\$\(|\|\|)\s*sleep\s+(\d+)", v.lower()):
        m = re.search(r"sleep\s+(\d+)", v.lower())
        if m:
            time.sleep(min(int(m.group(1)), 5))


def _ssti_eval(v: str):
    """Evaluate a {{ a*b }} arithmetic expression, like a naive template engine."""
    import re
    m = re.search(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", v)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    m = re.search(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}", v)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    return html.escape(v)
