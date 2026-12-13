"""Vulnerability classes the engine reports, with CWE / OWASP / severity metadata.

One entry per *kind*. Rule ids are ``corvex.<language>.<kind>`` so a finding is
traceable to the language spec that produced it, while the kind decides the
classification. Severities are defaults for a remotely reachable flow; flows from
local sources (CLI args, environment) are reported one level lower.
"""
from __future__ import annotations

KINDS: dict[str, dict] = {
    # ---------------------------------------------------------------- injection
    "sqli": dict(title="SQL injection", cwe=89, severity="high", owasp21="A03:2021", owasp25="A05:2025",
                 fix="Use parameterized queries / prepared statements with bound parameters; never "
                     "build SQL text from request data.", taint=True),
    "nosqli": dict(title="NoSQL injection", cwe=943, severity="high", owasp21="A03:2021", owasp25="A05:2025",
                   fix="Never pass request objects straight into query documents; cast values to the "
                       "expected scalar type and reject operator keys ($where, $ne, ...).", taint=True),
    "cmdi": dict(title="OS command injection", cwe=78, severity="critical", owasp21="A03:2021", owasp25="A05:2025",
                 fix="Avoid the shell: pass an argument list to the process API with shell disabled, "
                     "and validate arguments against an allow-list.", taint=True),
    "codeinj": dict(title="Code injection", cwe=94, severity="critical", owasp21="A03:2021", owasp25="A05:2025",
                    fix="Never evaluate request data as code (eval/exec/Function/ScriptEngine); use a "
                        "parser for the data format you expect.", taint=True),
    "pathtraver": dict(title="Path traversal", cwe=22, severity="high", owasp21="A01:2021", owasp25="A01:2025",
                       fix="Resolve the path, then verify it stays under an allowed base directory "
                           "(canonical-path prefix check); prefer IDs mapped to server-side file names.",
                       taint=True),
    "xss": dict(title="Cross-site scripting", cwe=79, severity="medium", owasp21="A03:2021", owasp25="A05:2025",
                fix="Encode output for its context (HTML body, attribute, JS, URL) or render through an "
                    "auto-escaping template engine; never mark request data as safe HTML.", taint=True),
    "ssti": dict(title="Server-side template injection", cwe=1336, severity="high", owasp21="A03:2021",
                 owasp25="A05:2025", fix="Never build template source from request data; pass data as "
                                         "template variables to a fixed template.", taint=True),
    "ldapi": dict(title="LDAP injection", cwe=90, severity="high", owasp21="A03:2021", owasp25="A05:2025",
                  fix="Escape user data with an LDAP filter encoder (RFC 4515) before building filters.",
                  taint=True),
    "xpathi": dict(title="XPath injection", cwe=643, severity="high", owasp21="A03:2021", owasp25="A05:2025",
                   fix="Use parameterized XPath (variables / resolvers) instead of concatenating input "
                       "into the expression.", taint=True),
    "loginj": dict(title="Log injection", cwe=117, severity="low", owasp21="A09:2021", owasp25="A09:2025",
                   fix="Strip CR/LF and encode user data before writing it to logs.", taint=True),
    "fileinclusion": dict(title="File inclusion (local / remote)", cwe=98, severity="critical", owasp21="A03:2021",
                          owasp25="A05:2025", fix="Never build include/require paths from request data; map "
                                                  "allowed values to fixed file names.", taint=True),
    "headerinj": dict(title="HTTP header injection", cwe=113, severity="medium", owasp21="A03:2021",
                      owasp25="A05:2025", fix="Reject CR/LF in values written to response headers.", taint=True),
    "reflection": dict(title="Unsafe reflection", cwe=470, severity="high", owasp21="A03:2021",
                       owasp25="A05:2025", fix="Map request values to an allow-list of classes/methods "
                                               "instead of loading them by name.", taint=True),
    # ------------------------------------------------------- server-side requests
    "ssrf": dict(title="Server-side request forgery", cwe=918, severity="high", owasp21="A10:2021",
                 owasp25="A01:2025", fix="Allow-list destination hosts/schemes, resolve and block internal "
                                         "address ranges, and never fetch a URL taken verbatim from a request.",
                 taint=True),
    "redirect": dict(title="Open redirect", cwe=601, severity="medium", owasp21="A01:2021", owasp25="A01:2025",
                     fix="Redirect only to relative paths or an allow-list of hosts; reject absolute and "
                         "protocol-relative (//) URLs from user input.", taint=True),
    # -------------------------------------------------------------- data handling
    "xxe": dict(title="XML external entity (XXE) injection", cwe=611, severity="high", owasp21="A05:2021",
                owasp25="A02:2025", fix="Disable DTDs and external entities on the XML parser before "
                                        "parsing untrusted input (or use a hardened parser).", taint=True),
    "deserialization": dict(title="Insecure deserialization", cwe=502, severity="critical", owasp21="A08:2021",
                            owasp25="A08:2025", fix="Never deserialize untrusted data with native object "
                                                    "serializers (pickle, ObjectInputStream, BinaryFormatter, "
                                                    "unsafe YAML loaders); use JSON with a schema.", taint=True),
    "trustbound": dict(title="Trust boundary violation", cwe=501, severity="medium", owasp21="A04:2021",
                       owasp25="A06:2025", fix="Validate request data before storing it in the server-side "
                                               "session; keep trusted and untrusted data separate.", taint=True),
    "massassign": dict(title="Mass assignment", cwe=915, severity="medium", owasp21="A08:2021",
                       owasp25="A08:2025", fix="Bind only an explicit allow-list of fields from request data.",
                       taint=True),
    # ------------------------------------------------------------------- crypto
    "hash": dict(title="Weak hash algorithm", cwe=328, severity="medium", owasp21="A02:2021", owasp25="A04:2025",
                 fix="Use SHA-256 or stronger for integrity; for passwords use a slow KDF (Argon2id, "
                     "scrypt, bcrypt, PBKDF2).", taint=False),
    "crypto": dict(title="Weak or broken cipher / mode", cwe=327, severity="medium", owasp21="A02:2021",
                   owasp25="A04:2025", fix="Use AES-GCM or ChaCha20-Poly1305; never DES/3DES/RC4/Blowfish "
                                           "or ECB mode.", taint=False),
    "weakrand": dict(title="Insecure randomness for a security value", cwe=330, severity="medium",
                     owasp21="A02:2021", owasp25="A04:2025",
                     fix="Generate tokens, session ids and secrets with a CSPRNG (secrets / SecureRandom / "
                         "crypto.randomBytes / RandomNumberGenerator).", taint=True),
    "tlsverify": dict(title="TLS certificate verification disabled", cwe=295, severity="high",
                      owasp21="A07:2021", owasp25="A04:2025",
                      fix="Keep certificate and hostname verification on; pin or add the CA instead of "
                          "disabling checks.", taint=False),
    "hardcodedkey": dict(title="Hard-coded signing key", cwe=321, severity="high", owasp21="A02:2021",
                         owasp25="A04:2025", fix="Load SECRET_KEY / JWT secrets from the environment or a "
                                                 "secrets manager, and rotate any key that was committed.",
                         taint=False),
    "jwt": dict(title="JWT signature not verified", cwe=347, severity="high", owasp21="A08:2021",
                owasp25="A08:2025", fix="Always verify JWT signatures with an explicit algorithm list; "
                                        "never accept alg=none.", taint=False),
    # ------------------------------------------------------------ configuration
    "securecookie": dict(title="Cookie without Secure flag", cwe=614, severity="low", owasp21="A05:2021",
                         owasp25="A02:2025", fix="Set the Secure (and HttpOnly, SameSite) attributes on "
                                                 "session and security cookies.", taint=False),
    "httponly": dict(title="Cookie without HttpOnly flag", cwe=1004, severity="low", owasp21="A05:2021",
                     owasp25="A02:2025", fix="Set HttpOnly on cookies that scripts do not need to read.",
                     taint=False),
    "debug": dict(title="Debug mode enabled", cwe=489, severity="medium", owasp21="A05:2021", owasp25="A02:2025",
                  fix="Disable debug mode / stack traces in production builds.", taint=False),
    "cors": dict(title="Permissive CORS policy", cwe=942, severity="medium", owasp21="A05:2021",
                 owasp25="A02:2025", fix="Allow-list trusted origins; never reflect the Origin header or "
                                         "combine '*' with credentials.", taint=False),
    "csrf": dict(title="CSRF protection disabled", cwe=352, severity="medium", owasp21="A01:2021",
                 owasp25="A01:2025", fix="Keep the framework's CSRF protection enabled for state-changing "
                                         "endpoints that use cookie authentication.", taint=False),
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "low", "info": "info"}


def meta(kind: str) -> dict:
    return KINDS.get(kind) or dict(title=kind, cwe=None, severity="medium", owasp21=None, owasp25=None,
                                   fix="", taint=False)


def lower(sev: str) -> str:
    return _DOWN.get(sev, sev)
