"""Lexical fallback: used for a language whose tree-sitter grammar is not installed, or a file
no parser accepts. Comments and string literals are blanked, then a small per-language table
finds (a) sink calls whose arguments contain a request source or a variable assigned from
one earlier in the file, and (b) high-confidence structural patterns (weak hashes / ciphers,
disabled TLS checks). Findings are reported with medium / low confidence."""
from __future__ import annotations

import re

from .. import ir
from ..analysis.engine import RawFinding
from ..analysis.values import Step
from ..rules.catalog import meta

_SRC = {
    "python": r"request\.(?:args|form|values|cookies|headers|json|data|files|get_json\(\))|request\.GET|request\.POST",
    "java": r"\.getParameter(?:Values|Map|Names)?\s*\(|\.getHeader(?:s)?\s*\(|\.getQueryString\s*\(|\.getCookies\s*\(|"
            r"@RequestParam|@PathVariable|@RequestBody",
    "javascript": r"\breq(?:uest)?\.(?:query|params|body|cookies|headers)\b|location\.(?:hash|search|href)|"
                  r"document\.(?:URL|referrer|cookie)",
    "typescript": r"\breq(?:uest)?\.(?:query|params|body|cookies|headers)\b|location\.(?:hash|search|href)|"
                  r"document\.(?:URL|referrer|cookie)",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->(?:input|get|query|post|all)\s*\(",
    "go": r"\.FormValue\s*\(|\.URL\.Query\(\)|\.PostFormValue\s*\(|\bc\.(?:Query|Param|PostForm|GetHeader)\s*\(|"
          r"\.Header\.Get\s*\(",
    "csharp": r"\bRequest\.(?:Query|Form|Headers|Cookies|QueryString|Params)\b|\[From(?:Query|Body|Route|Form)\]",
}

_SINKS = {
    "python": [("cmdi", r"\b(?:os\.system|os\.popen|subprocess\.\w+)\s*\("), ("codeinj", r"\b(?:eval|exec)\s*\("),
               ("sqli", r"\.execute(?:many|script)?\s*\("), ("pathtraver", r"\bopen\s*\("),
               ("deserialization", r"\b(?:pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\("),
               ("ssrf", r"\brequests\.(?:get|post|put|delete|request)\s*\(|urlopen\s*\("),
               ("redirect", r"\bredirect\s*\("), ("ssti", r"render_template_string\s*\(")],
    "java": [("sqli", r"\.(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement)\s*\("),
             ("cmdi", r"\.exec\s*\(|new\s+ProcessBuilder\s*\("),
             ("pathtraver", r"new\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\(|"
                            r"Paths\.get\s*\("),
             ("xss", r"\.getWriter\(\)\.(?:print|println|write|format|printf)\s*\("),
             ("redirect", r"\.sendRedirect\s*\("), ("ldapi", r"\.search\s*\("), ("xpathi", r"\.(?:evaluate|compile)\s*\(")],
    "javascript": [("cmdi", r"\b(?:exec|execSync|spawn|execFile)\s*\("), ("codeinj", r"\beval\s*\(|new\s+Function\s*\("),
                   ("sqli", r"\.(?:query|raw)\s*\("), ("pathtraver", r"\bfs\.\w+\s*\(|\.sendFile\s*\("),
                   ("xss", r"\bres\.(?:send|write|end)\s*\(|\.innerHTML\s*=|document\.write\s*\("),
                   ("redirect", r"\bres\.redirect\s*\("), ("ssrf", r"\b(?:axios(?:\.\w+)?|fetch|got)\s*\(")],
    "php": [("sqli", r"\b(?:mysqli_query|mysql_query|pg_query)\s*\(|->(?:query|exec|prepare)\s*\(|DB::(?:select|raw|statement)\s*\("),
            ("cmdi", r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\("), ("codeinj", r"\beval\s*\("),
            ("fileinclusion", r"\b(?:include|require)(?:_once)?\b"),
            ("pathtraver", r"\b(?:fopen|file_get_contents|file_put_contents|readfile|unlink)\s*\("),
            ("xss", r"\b(?:echo|print)\b|<\?="), ("deserialization", r"\bunserialize\s*\("),
            ("redirect", r"header\s*\(\s*['\"]Location")],
    "go": [("sqli", r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|Raw)\s*\("), ("cmdi", r"exec\.Command\s*\("),
           ("pathtraver", r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove)\s*\("),
           ("xss", r"fmt\.Fprint\w*\s*\(\s*w\b|\bw\.Write\s*\("), ("redirect", r"http\.Redirect\s*\("),
           ("ssrf", r"http\.(?:Get|Post|NewRequest)\s*\(")],
    "csharp": [("sqli", r"new\s+Sql(?:Command|DataAdapter)\s*\(|\.(?:ExecuteSqlRaw|FromSqlRaw)\s*\(|CommandText\s*="),
               ("cmdi", r"Process\.Start\s*\("), ("pathtraver", r"\bFile\.\w+\s*\("),
               ("xss", r"Response\.Write\s*\(|Html\.Raw\s*\("), ("redirect", r"\bRedirect\s*\(")],
}
_SINKS["typescript"] = _SINKS["javascript"]

_SAN = {
    "python": r"\b(?:int|float|escape|quote|basename|secure_filename|html\.escape)\s*\(",
    "java": r"encodeFor\w+\s*\(|Integer\.parseInt|htmlEscape|escapeHtml",
    "javascript": r"\b(?:parseInt|Number|escapeHtml|encodeURIComponent|DOMPurify\.sanitize)\s*\(",
    "php": r"\b(?:intval|htmlspecialchars|htmlentities|escapeshellarg|mysqli_real_escape_string|basename)\s*\(|\(int\)",
    "go": r"strconv\.\w+\s*\(|html\.EscapeString",
    "csharp": r"HtmlEncode|int\.Parse|Guid\.Parse",
}
_SAN["typescript"] = _SAN["javascript"]

_STRUCT = {
    "*": [("hash", r"\b(?:md5|MD5|sha1|SHA1)\b\s*[.(]", "weak hash algorithm"),
          ("tlsverify", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|"
                        r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)", "TLS certificate verification disabled"),
          ("crypto", r"getInstance\s*\(\s*\"DES|DES\.Create\(|\bdes\.NewCipher|MODE_ECB|/ECB/", "broken cipher or ECB mode")],
}

_ASSIGN = {
    "php": re.compile(r"(\$\w+)\s*(?:\.=|=)(?!=)\s*(.+)"),
    "go": re.compile(r"\b(\w+)\s*(?::=|=)(?!=)\s*(.+)"),
}
_DEFAULT_ASSIGN = re.compile(r"(?:\b(?:var|let|const|String|string|int|auto|final)\s+)?\b([A-Za-z_]\w*)\s*(?:\+=|=)(?!=)\s*(.+)")


def _blank(source: str, lang: str) -> list:
    """Replace comment text with spaces (keep columns / line numbers)."""
    out = []
    in_block = False
    for line in source.splitlines():
        s = line
        if in_block:
            end = s.find("*/")
            if end < 0:
                out.append("")
                continue
            s = " " * (end + 2) + s[end + 2:]
            in_block = False
        s = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group(0)), s)
        if "/*" in s and lang != "python":
            s = s[: s.find("/*")]
            in_block = True
        if lang == "python":
            s = re.sub(r"#.*$", "", s)
        elif lang == "php":
            s = re.sub(r"(?<!:)//.*$|#(?!\[).*$", "", s)
        else:
            s = re.sub(r"(?<!:)//.*$", "", s)
        out.append(s)
    return out


def parse(source: str, relpath: str, lang: str):
    m = ir.Module(path=relpath.replace("\\", "/"), lang=lang, source=source, lines=source.splitlines(),
                  parse_mode="lexical")
    m.toplevel = ir.Function(name="<module>", qualname="<module>", params=[], body=[], file=m.path, lang=lang)
    m.lexical_findings = scan_lines(m.path, source, lang)
    return m


def scan_lines(path, source, lang):
    lines = _blank(source, lang)
    src = re.compile(_SRC.get(lang, r"(?!x)x"))
    san = re.compile(_SAN.get(lang, r"(?!x)x"))
    sinks = [(k, re.compile(rx)) for k, rx in _SINKS.get(lang, [])]
    assign = _ASSIGN.get(lang, _DEFAULT_ASSIGN)
    tainted: dict = {}
    out = []
    seen = set()
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        m = assign.search(line)
        if m:
            var, rhs = m.group(1), m.group(2)
            hit = src.search(rhs) or any(re.search(r"(?<![\w$])" + re.escape(v) + r"\b", rhs) for v in tainted)
            if hit and not san.search(rhs):
                tainted[var] = i
            elif var in tainted and not hit and "+=" not in line and ".=" not in line:
                tainted.pop(var, None)
        for kind, rx in sinks:
            sm = rx.search(line)
            if not sm:
                continue
            tail = line[sm.start():]
            direct = src.search(tail)
            via = next((v for v in tainted if re.search(r"(?<![\w$])" + re.escape(v) + r"\b", tail)), None)
            if not (direct or via) or san.search(tail):
                continue
            key = (kind, i)
            if key in seen:
                continue
            seen.add(key)
            md = meta(kind)
            srcdesc = direct.group(0) if direct else f"{via} (line {tainted[via]})"
            out.append(RawFinding(kind=kind, lang=lang, file=path, line=i, col=sm.start(), end_line=i,
                                  trace=[Step(path, i, f"lexical match: {srcdesc} -> {sm.group(0).strip()}")],
                                  source=srcdesc, sink=sm.group(0).strip(), confidence="medium" if direct else "low",
                                  severity=md["severity"],
                                  message=f"{md['title']} (lexical analysis): {srcdesc} reaches {sm.group(0).strip()}"))
        for kind, rx, msg in _STRUCT["*"]:
            if re.search(rx, line) and (kind, i) not in seen:
                seen.add((kind, i))
                md = meta(kind)
                out.append(RawFinding(kind=kind, lang=lang, file=path, line=i, col=0, end_line=i,
                                      trace=[Step(path, i, msg)], source=None, sink=msg, confidence="low",
                                      severity=md["severity"], message=f"{md['title']} (lexical analysis): {msg}"))
    return out
