"""Passive security checks over captured traffic.

These inspect requests and responses already captured and raise findings
without sending anything. Each rule has false-positive controls modelled on
how a reviewer would triage it (e.g. page-level headers only on HTML 2xx
pages; cookie flags weighted by whether the cookie looks like a session; CORS
reported only for configurations that are weak whatever the allow-list).

Findings are aggregated: site-wide configuration once per origin, endpoint
issues once per endpoint, with the URLs they were seen at as instances.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlsplit

from ..findings import Aggregator, Finding
from ..models import Flow
from ..utils import header_all, header_get, is_textual, parse_set_cookie, shannon_entropy
from . import secrets as secrets_mod

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
_STATIC_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".eot", ".webp", ".avif", ".mp4", ".webm", ".pdf")
SESSION_COOKIE_HINTS = ("session", "sess", "sid", "phpsessid", "jsessionid", "asp.net_sessionid",
                        "aspxauth", "connect.sid", "auth", "token", "jwt", "remember", "login", "user")


def _mime(resp) -> str:
    return (resp.mime or header_get(resp.headers, "content-type") or "").split(";")[0].strip().lower()


def _is_html(resp) -> bool:
    m = _mime(resp)
    return m in ("text/html", "application/xhtml+xml")


def _is_js_or_css(req, resp) -> bool:
    m = _mime(resp)
    p = req.path.lower()
    return "javascript" in m or m == "text/css" or p.endswith((".js", ".mjs", ".css", ".map"))


def _ok(resp) -> bool:
    return 200 <= resp.status_code < 300


def _origin(req) -> str:
    return req.origin + "/"


def _endpoint(req) -> str:
    from .sitemap import template
    return f"{req.origin}{template(req.path)}"


def _site(host: str) -> str:
    """Registrable-ish site: last two labels (good enough for same-site tests
    without a public-suffix list; IPs and single labels stay whole)."""
    h = (host or "").lower().strip(".")
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    parts = h.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def session_like(name: str, value: str) -> bool:
    n = (name or "").lower()
    if any(h in n for h in SESSION_COOKIE_HINTS):
        return True
    return len(value or "") >= 20 and shannon_entropy(value) >= 3.5


def _f(fid, title, sev, loc, evidence, remediation, conf="firm", cat="config", cwe="", owasp="",
       **extra) -> Finding:
    return Finding(id=fid, title=title, severity=sev, confidence=conf, category=cat,
                   location=loc, evidence=evidence, remediation=remediation, cwe=cwe,
                   owasp=owasp, extra=extra)


# ---------------------------------------------------------------------------
# rules: response headers (site-wide, per origin)
# ---------------------------------------------------------------------------
def _csp_directives(csp: str) -> dict:
    out = {}
    for part in (csp or "").split(";"):
        bits = part.strip().split()
        if bits:
            out[bits[0].lower()] = [b.strip() for b in bits[1:]]
    return out


def rule_security_headers(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not _ok(resp):
        return
    origin, url = _origin(req), req.url
    html = _is_html(resp)
    csp = header_get(resp.headers, "content-security-policy")
    meta_csp = False
    if not csp and html and resp.body:
        m = re.search(r"<meta[^>]+http-equiv\s*=\s*[\"']?content-security-policy[\"']?[^>]*content\s*=\s*\"([^\"]+)\"",
                      resp.body[:20000], re.I)
        if m:
            csp, meta_csp = m.group(1), True
    if html:
        if not csp:
            agg.add(_f("missing-csp", "Content-Security-Policy not set", "low", origin,
                       "HTML response without a Content-Security-Policy header",
                       "Define a Content-Security-Policy (script-src with nonces/hashes, object-src 'none', base-uri 'self').",
                       cwe="CWE-693", owasp="A05:2021"), url)
        else:
            d = _csp_directives(csp)
            script = d.get("script-src", d.get("default-src", []))
            weak = []
            nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
            if "'unsafe-inline'" in script and not nonce_or_hash:
                weak.append("script-src allows 'unsafe-inline'")
            if "'unsafe-eval'" in script:
                weak.append("script-src allows 'unsafe-eval'")
            strict_dynamic = "'strict-dynamic'" in script and nonce_or_hash
            if any(s in ("*", "http:", "https:", "data:") for s in script) and not strict_dynamic:
                weak.append("script-src allows any host or data: URIs")
            if script == [] and "default-src" not in d and "script-src" not in d:
                weak.append("no script-src / default-src directive")
            if weak:
                agg.add(_f("weak-csp", "Content-Security-Policy does not restrict scripts", "low", origin,
                           "; ".join(weak), "Remove 'unsafe-inline'/'unsafe-eval' and wildcards from script-src; use nonces or hashes.",
                           cwe="CWE-693", owasp="A05:2021"), url)
        fa = "frame-ancestors" in _csp_directives(csp or "") and not meta_csp   # ignored in <meta>
        if not fa and not header_get(resp.headers, "x-frame-options"):
            agg.add(_f("missing-clickjacking-protection", "No clickjacking protection", "low", origin,
                       "HTML response without X-Frame-Options or CSP frame-ancestors",
                       "Send 'Content-Security-Policy: frame-ancestors 'self'' (or X-Frame-Options: DENY).",
                       cwe="CWE-1021", owasp="A05:2021"), url)
    if req.scheme == "https" and (html or "json" in _mime(resp)):
        hsts = header_get(resp.headers, "strict-transport-security")
        if not hsts:
            agg.add(_f("missing-hsts", "Strict-Transport-Security not set", "low", origin,
                       "HTTPS response without HSTS", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                       cwe="CWE-319", owasp="A05:2021"), url)
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if m and int(m.group(1)) < 15552000:
                agg.add(_f("weak-hsts", "HSTS max-age shorter than 180 days", "info", origin,
                           f"Strict-Transport-Security: {hsts}", "Use a max-age of at least one year.",
                           cwe="CWE-319", owasp="A05:2021"), url)
    if resp.body and not header_get(resp.headers, "x-content-type-options") and \
            (html or "json" in _mime(resp) or _is_js_or_css(req, resp)):
        agg.add(_f("missing-xcto", "X-Content-Type-Options: nosniff not set", "info", origin,
                   "Response without X-Content-Type-Options", "Send 'X-Content-Type-Options: nosniff'.",
                   cwe="CWE-693", owasp="A05:2021"), url)
    rp = (header_get(resp.headers, "referrer-policy") or "").lower()
    if "unsafe-url" in rp:
        agg.add(_f("unsafe-referrer-policy", "Referrer-Policy leaks full URLs cross-origin", "low", origin,
                   f"Referrer-Policy: {rp}", "Use strict-origin-when-cross-origin or stricter.",
                   cwe="CWE-200", owasp="A01:2021"), url)


def rule_cache_sensitive(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not _ok(resp) or req.method != "GET":
        return
    authed = bool(header_get(req.headers, "authorization")) or any(
        session_like(n, v) for n, v in req.cookies)
    if not authed or not (_is_html(resp) or "json" in _mime(resp)):
        return
    cc = (header_get(resp.headers, "cache-control") or "").lower()
    if "no-store" in cc or "private" in cc:
        return
    agg.add(_f("cacheable-authenticated-response", "Authenticated response may be cached", "low",
               _origin(req), f"Cache-Control: {cc or '(absent)'} on an authenticated {_mime(resp)} response",
               "Send 'Cache-Control: no-store' (or private, no-cache) on responses that contain user data.",
               cwe="CWE-525", owasp="A04:2021"), req.url)


def rule_cookies(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp:
        return
    origin = _origin(req)
    for sc in header_all(resp.headers, "set-cookie"):
        c = parse_set_cookie(sc)
        name, value = c.get("name") or "", c.get("value") or ""
        if not name or value in ("", "deleted") or _expired(c):
            continue
        sess = session_like(name, value)
        ss = str(c.get("samesite") or "").lower() if c.get("samesite") not in (True, None) else ""
        loc = f"{origin}#cookie={name}"
        if req.scheme == "https" and not c.get("secure"):
            agg.add(_f("cookie-without-secure", f"Cookie '{name}' without the Secure flag",
                       "low" if sess else "info", loc, f"Set-Cookie: {name}=…; Secure absent",
                       "Set Secure on every cookie served over HTTPS.", cwe="CWE-614",
                       owasp="A05:2021", cookie=name), req.url)
        csrf_cookie = any(t in name.lower() for t in ("xsrf", "csrf"))
        if not c.get("httponly") and sess and not csrf_cookie:
            agg.add(_f("cookie-without-httponly", f"Session cookie '{name}' readable by scripts",
                       "low", loc, f"Set-Cookie: {name}=…; HttpOnly absent",
                       "Set HttpOnly on session cookies.", cwe="CWE-1004", owasp="A05:2021",
                       cookie=name), req.url)
        if ss == "none" and not c.get("secure"):
            agg.add(_f("cookie-samesite-none-insecure", f"Cookie '{name}' is SameSite=None without Secure",
                       "low", loc, "SameSite=None requires Secure; browsers reject or downgrade it",
                       "Add Secure, or use SameSite=Lax.", cwe="CWE-1275", owasp="A05:2021",
                       cookie=name), req.url)
        elif sess and ss == "none":
            agg.add(_f("cookie-samesite-none", f"Session cookie '{name}' sent on cross-site requests",
                       "info", loc, "SameSite=None", "Use SameSite=Lax or Strict unless cross-site use is required, and keep CSRF defenses.",
                       cwe="CWE-1275", owasp="A01:2021", cookie=name), req.url)
        dom = str(c.get("domain") or "").lstrip(".").lower()
        if dom and sess and dom != req.host.lower() and req.host.lower().endswith("." + dom) \
                and dom.count(".") <= 1:
            agg.add(_f("cookie-loosely-scoped", f"Session cookie '{name}' scoped to the parent domain",
                       "info", loc, f"Domain={dom} while served by {req.host}",
                       "Omit Domain (host-only cookie) unless sibling subdomains must share it.",
                       cwe="CWE-565", owasp="A05:2021", cookie=name), req.url)


def _expired(c: dict) -> bool:
    exp = str(c.get("expires") or "")
    if "1970" in exp:
        return True
    raw = (c.get("raw") or "").lower()
    return bool(re.search(r"max-age\s*=\s*(0|-\d+)\b", raw))


def rule_cors(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp:
        return
    acao = (header_get(resp.headers, "access-control-allow-origin") or "").strip()
    acac = (header_get(resp.headers, "access-control-allow-credentials") or "").strip().lower() == "true"
    if not acao:
        return
    origin = _origin(req)
    if acao == "null" and acac:
        agg.add(_f("cors-null-origin", "CORS trusts the 'null' origin with credentials", "medium", origin,
                   "Access-Control-Allow-Origin: null with Allow-Credentials: true",
                   "Never allow-list 'null' — sandboxed iframes and data: URLs can claim it.",
                   cwe="CWE-942", owasp="A05:2021"), req.url)
    elif acao == "*" and acac:
        agg.add(_f("cors-wildcard-credentials", "CORS wildcard combined with credentials", "low", origin,
                   "Access-Control-Allow-Origin: * with Allow-Credentials: true (browsers refuse it, so it signals a broken policy)",
                   "Reflect only allow-listed origins when credentials are needed.",
                   cwe="CWE-942", owasp="A05:2021"), req.url)
    elif acao not in ("*", "null"):
        ro = header_get(req.headers, "origin") or ""
        if ro and acao == ro and acac and _site(urlsplit(ro).hostname or "") != _site(req.host):
            agg.add(_f("cors-cross-site-credentials", "CORS grants a cross-site origin credentialed access",
                       "info", origin, f"Allowed origin {acao} (credentials) — confirm it is on the allow-list on purpose; test arbitrary origins with the Repeater",
                       "Allow-list exact trusted origins; never reflect the Origin header.",
                       conf="tentative", cwe="CWE-942", owasp="A05:2021"), req.url)


# ---------------------------------------------------------------------------
# rules: disclosure
# ---------------------------------------------------------------------------
ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\):"), "Python traceback"),
    (re.compile(r"\bat [\w.$]+\([\w$]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"(?:Exception|Error) in thread \"[^\"]+\""), "Java exception"),
    (re.compile(r"System\.(?:NullReferenceException|Data\.SqlClient|Web\.HttpException)|Server Error in '/' Application"), ".NET exception"),
    (re.compile(r"(?:Fatal error|Warning|Parse error|Notice)</b>:\s.+? in <b>[^<]+</b> on line <b>\d+"), "PHP error"),
    (re.compile(r"You have an error in your SQL syntax|mysqli?_[a-z_]+\(\)|SQLSTATE\[\w+\]"), "SQL error"),
    (re.compile(r"\bORA-\d{5}\b"), "Oracle database error"),
    (re.compile(r"PG::[A-Z]\w+Error|org\.postgresql\.util\.PSQLException|ERROR:\s+syntax error at or near"), "PostgreSQL error"),
    (re.compile(r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for"), "SQL Server error"),
    (re.compile(r"SQLite(?:3)?::|SQLiteException|sqlite3\.OperationalError"), "SQLite error"),
    (re.compile(r"\bat\s+[^\n()]{1,160}\((?:/|[A-Za-z]:\\|file:)[^)\n]+\.(?:js|mjs|cjs|ts):\d+:\d+\)"), "Node.js stack trace"),
    (re.compile(r"Whitelabel Error Page"), "Spring Boot error page"),
    (re.compile(r"<title>(?:Action Controller: Exception caught|.*?Django.*?Debug)|You're seeing this error because you have <code>DEBUG = True</code>", re.I), "Django / Rails debug page"),
    (re.compile(r"Whoops! There was an error|window\.ignite\s*=|<title>Illuminate\\"), "Laravel debug page"),
]


def rule_errors(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not resp.body or not is_textual(resp.mime) or _is_js_or_css(req, resp):
        return
    head = resp.body[:65536]
    for rx, label in ERROR_SIGNATURES:
        if rx.search(head):
            sql = "SQL" in label or "database" in label or "PostgreSQL" in label or "SQLite" in label
            agg.add(_f("verbose-error", f"Verbose error disclosed: {label}", "medium" if sql else "low",
                       _endpoint(req), f"{label} in a {resp.status_code} response",
                       "Return generic error pages; log details server-side only."
                       + (" A database error triggered by input is also a strong SQL-injection lead — verify it." if sql else ""),
                       cat="disclosure", cwe="CWE-209", owasp="A05:2021"), req.url)
            break
    if re.search(r"<title>\s*Index of /", head, re.I) and (
            "Parent Directory" in head or re.search(r"<h1>\s*Index of /", head, re.I)
            and re.search(r"<a href=\"\.\./\">", head)):
        agg.add(_f("directory-listing", "Directory listing enabled", "low", _endpoint(req),
                   "Autoindex page", "Disable directory listings (autoindex off / Options -Indexes).",
                   cat="disclosure", cwe="CWE-548", owasp="A05:2021"), req.url)


_EXPOSED = [
    (re.compile(r"^/\.git/(config|HEAD)$"), re.compile(r"\[core\]|^ref: refs/", re.M), ".git repository metadata", "high"),
    (re.compile(r"(^|/)\.env(\.\w+)?$"), re.compile(r"^[A-Z][A-Z0-9_]{2,}=.+", re.M), "environment file (.env)", "high"),
    (re.compile(r"phpinfo|info\.php$"), re.compile(r"<title>phpinfo\(\)</title>|PHP Version \d"), "phpinfo() output", "medium"),
    (re.compile(r"\.(?:bak|old|orig|swp|save)$|~$"), re.compile(r"\S"), "backup/editor file", "medium"),
    (re.compile(r"(^|/)(actuator/(env|heapdump|configprops|mappings)|actuator)$"), re.compile(r"\"(propertySources|activeProfiles|_links)\""), "Spring Boot actuator endpoint", "medium"),
    (re.compile(r"(^|/)server-status$"), re.compile(r"Apache Server Status"), "Apache server-status", "low"),
    (re.compile(r"\.(?:sql|sqlite|db)$"), re.compile(r"CREATE TABLE|INSERT INTO|SQLite format 3"), "database dump", "high"),
    (re.compile(r"(^|/)(web\.config|WEB-INF/web\.xml)$"), re.compile(r"<configuration|<web-app"), "server configuration file", "high"),
    (re.compile(r"\.DS_Store$"), re.compile(r"Bud1"), ".DS_Store file", "low"),
]


def rule_exposed_files(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or resp.status_code != 200:
        return
    body = resp.body or ""
    raw = resp.body_raw or b""
    for prx, brx, label, sev in _EXPOSED:
        if prx.search(req.path) and (brx.search(body[:20000]) or (label == ".DS_Store file" and b"Bud1" in raw[:64])):
            if _is_html(resp) and label in ("backup/editor file",) and "<html" in body[:500].lower():
                continue          # soft-404 page
            agg.add(_f("exposed-file", f"Sensitive file exposed: {label}", sev, _endpoint(req),
                       f"{req.path} returned 200 with matching content",
                       "Remove the file from the web root or block it at the server.",
                       cat="disclosure", cwe="CWE-538", owasp="A05:2021"), req.url)
            return
    if req.path.endswith(".map") and '"sources"' in body[:4000] and '"mappings"' in body[:20000]:
        agg.add(_f("source-map-exposed", "JavaScript source map exposed", "low", _origin(req),
                   f"{req.path} returns the original sources map",
                   "Do not deploy .map files publicly (or restrict them to internal users).",
                   cat="disclosure", cwe="CWE-540", owasp="A05:2021"), req.url)
    if '"__schema"' in body[:20000] and '"queryType"' in body[:200000]:
        agg.add(_f("graphql-introspection", "GraphQL introspection enabled", "low", _endpoint(req),
                   "Introspection result returned", "Disable introspection in production.",
                   cat="disclosure", cwe="CWE-200", owasp="A05:2021"), req.url)


_VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                    "x-generator", "x-runtime-version", "x-drupal-cache-version")


def rule_version_disclosure(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp:
        return
    for hk in _VERSION_HEADERS:
        v = header_get(resp.headers, hk)
        if v and re.search(r"\d+\.\d+", v):
            agg.add(_f("version-disclosure", "Software version disclosed in headers", "info",
                       _origin(req), f"{hk}: {v}", "Remove version numbers from Server / X-Powered-By headers.",
                       cat="disclosure", cwe="CWE-200", owasp="A05:2021"), req.url)
    for hk, label, sev in (("x-debug-token", "Symfony profiler token", "low"),
                           ("x-debug-token-link", "Symfony profiler link", "low"),
                           ("x-chromelogger-data", "ChromeLogger debug data", "medium"),
                           ("x-backend-server", "internal backend host", "info")):
        v = header_get(resp.headers, hk)
        if v:
            agg.add(_f("debug-header", f"Debug information header: {label}", sev, _origin(req),
                       f"{hk}: {v[:80]}", "Disable debug tooling and internal headers in production.",
                       cat="disclosure", cwe="CWE-215", owasp="A05:2021"), req.url)


_PRIVATE_IP = re.compile(r"(?<![\d.])(10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?![\d.])")


def rule_private_ip(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not resp.body or not is_textual(resp.mime) or _is_js_or_css(req, resp):
        return
    try:
        if ipaddress.ip_address(req.host).is_private:
            return
    except ValueError:
        pass
    text = resp.body[:65536] + "\n" + "\n".join(v for _k, v in resp.headers)
    for m in _PRIVATE_IP.finditer(text):
        ip = m.group(1)
        try:
            if all(0 <= int(x) <= 255 for x in ip.split(".")):
                agg.add(_f("private-ip-disclosure", "Internal IP address disclosed", "info",
                           _origin(req), f"{ip} in a response from {req.host}",
                           "Strip internal addresses from responses and headers.",
                           cat="disclosure", cwe="CWE-200", owasp="A05:2021"), req.url)
                return
        except ValueError:
            continue


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CARD = re.compile(r"(?<![\d.,_\-])((?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6011)(?:[ -]?\d{4}){2}[ -]?\d{3,4})(?![\d.,_\-])")


def rule_pii(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not resp.body or not is_textual(resp.mime) or _is_js_or_css(req, resp):
        return
    for m in _CARD.finditer(resp.body[:200000]):
        num = re.sub(r"[ -]", "", m.group(1))
        if 13 <= len(num) <= 16 and _luhn(num) and len(set(num)) > 3:
            agg.add(_f("card-number-disclosure", "Payment card number in a response", "medium",
                       _endpoint(req), f"Luhn-valid number ending {num[-4:]}",
                       "Mask card numbers (show the last four digits at most) and avoid returning PANs.",
                       cat="disclosure", cwe="CWE-359", owasp="A02:2021"), req.url)
            return


_JAVA_SER = re.compile(r"\brO0AB[A-Za-z0-9+/=]{10,}")


def rule_serialized_objects(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    blobs = [("request", req.body or ""), ("request", req.url)] + [("request", v) for _k, v in req.cookies]
    if resp:
        blobs.append(("response", (resp.body or "")[:65536]))
    raw = (req.body_raw or b"")[:4] if req.body_raw else b""
    hit = raw.startswith(b"\xac\xed\x00\x05") or any(_JAVA_SER.search(b) for _w, b in blobs)
    if hit:
        agg.add(_f("java-serialized-object", "Java serialized object in traffic", "medium",
                   _endpoint(req), "Java serialization stream (rO0AB / 0xACED) observed",
                   "Do not deserialize client-supplied data; use JSON with schema validation or a look-ahead allow-list.",
                   conf="tentative", cat="surface", cwe="CWE-502", owasp="A08:2021"), req.url)


# ---------------------------------------------------------------------------
# rules: transport and page content
# ---------------------------------------------------------------------------
_TAG_SRC = re.compile(r"<(script|iframe|link|img|form|object|embed|audio|video|source)\b([^>]*)>", re.I)
_ATTR = re.compile(r"""(src|href|action|data)\s*=\s*["']?([^"'\s>]+)""", re.I)


def _attrs(tag_body: str) -> dict:
    return {m.group(1).lower(): m.group(2) for m in _ATTR.finditer(tag_body)}


def rule_page_content(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not _ok(resp) or not _is_html(resp) or not resp.body:
        return
    body = resp.body[:500000]
    origin, url = _origin(req), req.url
    own_site = _site(req.host)
    for m in _TAG_SRC.finditer(body):
        tag, rest = m.group(1).lower(), m.group(2)
        a = _attrs(rest)
        ref = a.get("src") or a.get("href") or a.get("action") or a.get("data") or ""
        if tag == "link" and "stylesheet" not in rest.lower():
            continue
        if req.scheme == "https" and ref.lower().startswith("http://"):
            active = tag in ("script", "iframe", "link", "object", "embed", "form")
            if tag == "form":
                agg.add(_f("form-to-http", "HTTPS page posts a form to plain HTTP", "medium", _endpoint(req),
                           f"<form action=\"{ref[:100]}\">", "Point form actions at HTTPS endpoints.",
                           cat="transport", cwe="CWE-319", owasp="A02:2021"), url)
            else:
                agg.add(_f("mixed-content-active" if active else "mixed-content-passive",
                           "Mixed content: " + ("scripts/frames" if active else "media") + " loaded over HTTP",
                           "medium" if active else "info", _endpoint(req), f"<{tag} {ref[:100]}>",
                           "Load every sub-resource over HTTPS.", cat="transport",
                           cwe="CWE-319", owasp="A02:2021"), url)
        if tag == "script" and ref.lower().startswith(("http://", "https://", "//")):
            host = urlsplit(ref if not ref.startswith("//") else "https:" + ref).hostname or ""
            if host and _site(host) != own_site and "integrity" not in rest.lower():
                agg.add(_f("third-party-script-without-sri", "Third-party script without Subresource Integrity",
                           "info", origin, f"<script src=\"{ref[:100]}\"> without integrity",
                           "Pin third-party scripts with integrity= (SRI) or self-host them.",
                           cwe="CWE-829", owasp="A08:2021", script_host=host), url)
            if host and re.search(r"(^|\.)(polyfill\.io|bootcss\.com|bootcdn\.net|staticfile\.net|staticfile\.org|unionadjs\.com|xhsbpza\.com|union\.macoms\.la|newcrbpc\.com)$", host):
                agg.add(_f("compromised-script-host", "Script loaded from a known-compromised CDN", "high",
                           origin, f"<script src=\"{ref[:100]}\">",
                           "Remove the script or switch to a trusted mirror (the polyfill.io domain was taken over in 2024).",
                           cat="surface", cwe="CWE-829", owasp="A08:2021"), url)
    if req.scheme == "http" and re.search(r"<input[^>]+type\s*=\s*[\"']?password", body, re.I):
        agg.add(_f("password-form-over-http", "Password form served over plain HTTP", "medium",
                   _endpoint(req), "type=password input on an http:// page",
                   "Serve login pages over HTTPS only and redirect HTTP to HTTPS with HSTS.",
                   cat="transport", cwe="CWE-319", owasp="A02:2021"), url)
    for c in re.findall(r"<!--(.*?)-->", body[:200000], re.S):
        if re.search(r"(?i)\b(password|passwd|secret|api[_-]?key|private key|todo:? .*?(auth|security|hack))\b", c) \
                and len(c) < 2000:
            agg.add(_f("sensitive-html-comment", "Sensitive keyword in an HTML comment", "info",
                       _endpoint(req), c.strip()[:120], "Strip developer comments from production pages.",
                       conf="tentative", cat="disclosure", cwe="CWE-615", owasp="A05:2021"), url)
            break


def rule_session_in_url(flow: Flow, agg: Aggregator):
    req = flow.request
    m = re.search(r"(?i)[;?&](jsessionid|phpsessid|sid|sessionid|aspsessionid\w*)=([^&;#]{9,})", req.url)
    if m:
        agg.add(_f("session-id-in-url", "Session identifier in the URL", "medium", _endpoint(req),
                   f"{m.group(1)}=… in the URL", "Keep session identifiers in cookies only; disable URL rewriting.",
                   cat="auth", cwe="CWE-598", owasp="A07:2021"), req.url)


def rule_redirect_param(flow: Flow, agg: Aggregator):
    req, resp = flow.request, flow.response
    if not resp or not (300 <= resp.status_code < 400):
        return
    loc = header_get(resp.headers, "location") or ""
    if not loc.lower().startswith(("http://", "https://", "//")):
        return
    lhost = urlsplit(loc if not loc.startswith("//") else "https:" + loc).hostname or ""
    if not lhost or _site(lhost) == _site(req.host):
        return
    for name, value in req.query:
        if value and (value == loc or (len(value) > 6 and value in loc)):
            agg.add(_f("redirect-parameter", f"Parameter '{name}' controls an off-site redirect", "low",
                       _endpoint(req), f"{name}={value[:80]} -> Location: {loc[:100]}",
                       "Redirect only to allow-listed destinations; verify with the Repeater whether arbitrary hosts are accepted.",
                       conf="tentative", cat="surface", cwe="CWE-601", owasp="A01:2021", param=name), req.url)
            return


RULES = (rule_security_headers, rule_cache_sensitive, rule_cookies, rule_cors, rule_errors,
         rule_exposed_files, rule_version_disclosure, rule_private_ip, rule_pii,
         rule_serialized_objects, rule_page_content, rule_session_in_url, rule_redirect_param)

RULE_IDS = (
    "missing-csp", "weak-csp", "missing-clickjacking-protection", "missing-hsts", "weak-hsts",
    "missing-xcto", "unsafe-referrer-policy", "cacheable-authenticated-response",
    "cookie-without-secure", "cookie-without-httponly", "cookie-samesite-none-insecure",
    "cookie-samesite-none", "cookie-loosely-scoped", "cors-null-origin", "cors-wildcard-credentials",
    "cors-cross-site-credentials", "verbose-error", "directory-listing", "exposed-file",
    "source-map-exposed", "graphql-introspection", "version-disclosure", "debug-header",
    "private-ip-disclosure", "card-number-disclosure", "java-serialized-object", "form-to-http",
    "mixed-content-active", "mixed-content-passive", "third-party-script-without-sri",
    "compromised-script-host", "password-form-over-http", "sensitive-html-comment",
    "session-id-in-url", "redirect-parameter",
)


def check_flow(flow: Flow) -> list[Finding]:
    agg = Aggregator()
    for rule in RULES:
        rule(flow, agg)
    return agg.findings()


def check_all(flows: Iterable[Flow], include_secrets: bool = True) -> list[Finding]:
    agg = Aggregator()
    flows = list(flows)
    for f in flows:
        for rule in RULES:
            try:
                rule(f, agg)
            except Exception:       # one malformed flow never stops the scan
                continue
    if include_secrets:
        for finding, inst in secrets_mod.findings_from(flows):
            agg.add(finding, inst)
    return agg.findings()
