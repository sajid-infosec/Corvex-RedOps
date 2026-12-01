"""Detect secrets, tokens and credentials in captured traffic — passively.

Two outputs:

* an **inventory** (``SecretHit``) of every credential-like value seen, masked,
  de-duplicated by value, with where it was seen — the operator's view of the
  session material in play;
* **findings** only where the placement is itself a weakness: a provider secret
  shipped to the client, a credential returned in a response, credentials in a
  URL or over cleartext, a weak or unsigned JWT. A session token in an
  ``Authorization`` header or a password in an HTTPS login form is normal and is
  inventoried, not reported.

Provider patterns are strict (fixed prefixes, lengths, and the CRC32 checksum
GitHub and npm tokens carry), documented example keys and test-mode keys are
recognised, and values are never stored unmasked in the report.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import zlib
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from ..findings import Finding
from ..models import Flow
from ..utils import (JWT_RE, decode_jwt, flatten_json, is_textual,
                     mask_secret, safe_json, shannon_entropy)

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b62(n: int, width: int = 6) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(width, "0")


def checksum_ok(token: str) -> bool:
    """GitHub (ghp_/gho_/ghu_/ghs_/ghr_) and npm (npm_) token checksum: the last
    6 characters are base62(CRC32(the 30 random characters))."""
    body = token.split("_", 1)[1] if "_" in token else ""
    if len(body) != 36:
        return False
    return _b62(zlib.crc32(body[:30].encode())) == body[30:]


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    rx: re.Pattern
    severity: str          # severity when exposed to / embedded in the client
    group: int = 0
    validate: object = None
    test_marker: str = ""  # substring that marks a test/sandbox key


P = re.compile
PROVIDERS: list[Provider] = [
    Provider("private_key", "Private key", P(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"), "critical"),
    Provider("gcp_service_account", "Google Cloud service-account key", P(r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,2000}?\"private_key\"\s*:"), "critical"),
    Provider("aws_secret_key", "AWS secret access key", P(r"(?i)aws.{0,24}?(?:secret|sk).{0,24}?[\"'=:\s]{1,4}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), "critical", group=1),
    Provider("aws_access_key_id", "AWS access key ID", P(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"), "medium", group=1),
    Provider("github_token", "GitHub token", P(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b"), "critical", group=1, validate=checksum_ok),
    Provider("github_fine_grained", "GitHub fine-grained token", P(r"\b(github_pat_[A-Za-z0-9_]{82})\b"), "critical", group=1),
    Provider("gitlab_token", "GitLab token", P(r"\b(glpat-[A-Za-z0-9_\-]{20,50})\b"), "critical", group=1),
    Provider("slack_token", "Slack token", P(r"\b(xox[abposre]-[0-9A-Za-z-]{10,250})\b"), "high", group=1),
    Provider("slack_webhook", "Slack webhook URL", P(r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_\-]{30,})"), "high", group=1),
    Provider("stripe_secret", "Stripe secret key", P(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,99})\b"), "critical", group=1, test_marker="_test_"),
    Provider("google_api_key", "Google API key", P(r"\b(AIza[0-9A-Za-z\-_]{35})(?![0-9A-Za-z\-_])"), "medium", group=1),
    Provider("google_oauth_token", "Google OAuth access token", P(r"\b(ya29\.[0-9A-Za-z\-_]{30,})"), "high", group=1),
    Provider("azure_storage_key", "Azure storage account key", P(r"(AccountKey=[A-Za-z0-9+/]{86}==)"), "critical", group=1),
    Provider("azure_sas", "Azure shared access signature", P(r"((?:[?&]|^)sv=\d{4}-\d{2}-\d{2}[^\s\"'<>]{0,300}?[?&]sig=[A-Za-z0-9%+/=]{40,})"), "high", group=1),
    Provider("sendgrid_key", "SendGrid API key", P(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), "critical", group=1),
    Provider("twilio_api_key", "Twilio API key", P(r"\b(SK[0-9a-f]{32})\b"), "high", group=1),
    Provider("mailgun_key", "Mailgun API key", P(r"\b(key-[0-9a-f]{32})\b"), "high", group=1),
    Provider("npm_token", "npm access token", P(r"\b(npm_[A-Za-z0-9]{36})\b"), "critical", group=1, validate=checksum_ok),
    Provider("pypi_token", "PyPI upload token", P(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})"), "critical", group=1),
    Provider("openai_key", "OpenAI API key", P(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,})"), "critical", group=1),
    Provider("anthropic_key", "Anthropic API key", P(r"\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,120})"), "critical", group=1),
    Provider("huggingface_token", "Hugging Face token", P(r"\b(hf_[A-Za-z]{34})\b"), "high", group=1),
    Provider("digitalocean_token", "DigitalOcean token", P(r"\b(do[por]_v1_[a-f0-9]{64})\b"), "critical", group=1),
    Provider("shopify_token", "Shopify token", P(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"), "critical", group=1),
    Provider("telegram_bot_token", "Telegram bot token", P(r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b"), "high", group=1),
    Provider("mapbox_secret", "Mapbox secret token", P(r"\b(sk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})"), "high", group=1),
    Provider("postman_key", "Postman API key", P(r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"), "high", group=1),
    Provider("newrelic_key", "New Relic user key", P(r"\b(NRAK-[A-Z0-9]{27})\b"), "high", group=1),
    Provider("vault_token", "HashiCorp Vault token", P(r"\b(hvs\.[A-Za-z0-9_\-]{90,})"), "critical", group=1),
    Provider("grafana_token", "Grafana service-account token", P(r"\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})\b"), "high", group=1),
    Provider("databricks_token", "Databricks token", P(r"\b(dapi[a-f0-9]{32}(?:-\d)?)\b"), "high", group=1),
    Provider("linear_key", "Linear API key", P(r"\b(lin_api_[A-Za-z0-9]{40})\b"), "high", group=1),
    Provider("square_token", "Square access token", P(r"\b(EAAA[A-Za-z0-9_\-]{60})\b|\b(sq0csp-[A-Za-z0-9_\-]{43})\b"), "critical", group=0),
    Provider("facebook_token", "Facebook access token", P(r"\b(EAA[BCDGIJ][A-Za-z0-9]{80,})"), "high", group=1),
    Provider("url_credentials", "Credentials embedded in a URL", P(r"\b((?:https?|ftp)://[^/\s:@\"'<>]{1,64}:[^/\s@\"'<>]{1,128}@[A-Za-z0-9.\-]+)"), "high", group=1),
]

# documented example / placeholder values that are not secrets
_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
             "AKIAI44QH8DHBEXAMPLE", "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"}
_PLACEHOLDER = re.compile(r"(?i)(x{6,}|\*{4,}|example|sample|dummy|placeholder|your[_-]?(api[_-]?)?key|changeme|redacted|<[^>]+>|\$\{)")

CREDENTIAL_NAMES = {"password", "passwd", "pwd", "pass", "passphrase", "secret", "client_secret",
                    "apikey", "api_key", "api-key", "access_token", "refresh_token", "auth_token",
                    "id_token", "token", "sessionid", "session_id", "private_key", "secret_key",
                    "aws_secret_access_key", "credentials"}
PASSWORD_NAMES = {"password", "passwd", "pwd", "pass", "passphrase", "new_password",
                  "current_password", "old_password", "confirm_password", "pin"}
RESPONSE_SECRET_NAMES = {"password", "passwd", "pwd", "client_secret", "private_key",
                         "secret_key", "aws_secret_access_key", "api_secret", "password_hash",
                         "passwordhash", "hashed_password"}
USERNAME_NAMES = {"username", "user", "uname", "login", "email", "userid", "user_id"}
SENSITIVE_HEADERS = {"authorization", "x-api-key", "x-auth-token", "api-key",
                     "x-access-token", "x-csrf-token", "proxy-authorization"}

# Offline check of HMAC-signed JWTs against well-known placeholder secrets.
# Verifying a signature locally sends nothing; a hit means anyone can forge tokens.
WEAK_JWT_SECRETS = ("secret", "password", "123456", "changeme", "your-256-bit-secret",
                    "your-secret-key", "jwt_secret", "jwtsecret", "secretkey", "secret_key",
                    "supersecret", "super-secret", "key", "test", "admin", "default", "qwerty",
                    "mysecret", "my_secret", "secret123", "token", "s3cr3t", "shhhhh",
                    "keyboard cat", "my_secret_key", "development", "dev", "your_jwt_secret",
                    "change_this", "changeit", "pass", "1234567890", "abc123", "letmein",
                    "jwt", "auth", "private", "hello", "example", "app_secret", "notasecret")


@dataclass
class SecretHit:
    kind: str                 # provider:<name> | jwt | bearer | basic-auth | credential-field | username-field | high-entropy
    name: str
    masked_value: str
    location: str             # method + url
    where: str                # req-header | req-query | req-body | cookie | resp-header | resp-body
    severity: str = "info"
    detail: dict = field(default_factory=dict)
    fingerprint: str = ""     # sha256 of the value (never the value itself)
    occurrences: int = 1

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "masked_value": self.masked_value,
                "location": self.location, "where": self.where, "severity": self.severity,
                "detail": self.detail, "fingerprint": self.fingerprint,
                "occurrences": self.occurrences}


def _fp(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def is_placeholder(value: str) -> bool:
    if value in _EXAMPLES:
        return True
    if _PLACEHOLDER.search(value or ""):
        return True
    core = re.sub(r"^[A-Za-z]+[_\-.]", "", value or "")
    return len(set(core)) <= 3 and len(core) >= 8


def scan_text(text: str, location: str, where: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    if not text:
        return hits
    for prov in PROVIDERS:
        for m in prov.rx.finditer(text):
            val = next((g for g in m.groups() if g), None) if prov.group == 0 and m.groups() \
                else (m.group(prov.group) if prov.group else m.group(0))
            if not val:
                continue
            if prov.validate is not None and not prov.validate(val):
                continue
            test = bool(prov.test_marker and prov.test_marker in val)
            placeholder = is_placeholder(val)
            masked = mask_secret(val) if prov.name not in ("private_key", "gcp_service_account") \
                else f"[{prov.label}]"
            if prov.name == "url_credentials":
                masked = re.sub(r"(://[^:/]+:)[^@]+@", r"\1****@", val)
            hits.append(SecretHit(kind=f"provider:{prov.name}", name=prov.label,
                                  masked_value=masked, location=location, where=where,
                                  severity="info" if (test or placeholder) else prov.severity,
                                  detail={"test_key": test, "placeholder": placeholder,
                                          "checksum_valid": True if prov.validate else None},
                                  fingerprint=_fp(val)))
    for jwt in JWT_RE.findall(text):
        hits.append(_jwt_hit(jwt, location, where))
    return hits


def _jwt_hit(jwt: str, location: str, where: str) -> SecretHit:
    dec = decode_jwt(jwt)
    detail: dict = {}
    if dec:
        payload = dec["payload"] if isinstance(dec.get("payload"), dict) else {}
        detail = {"alg": dec.get("alg"), "claims": list(payload.keys())[:16],
                  "has_signature": dec.get("has_signature")}
        for tc in ("exp", "iat", "nbf", "sub", "iss", "aud", "role", "roles", "scope"):
            if tc in payload:
                detail[tc] = payload[tc]
    return SecretHit(kind="jwt", name="jwt", masked_value=mask_secret(jwt), location=location,
                     where=where, severity="info", detail=detail, fingerprint=_fp(jwt))


def _scan_headers(headers, location, where) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for k, v in headers:
        kl = k.lower()
        if kl in ("authorization", "proxy-authorization"):
            scheme, _, rest = v.partition(" ")
            sl = scheme.lower()
            if sl == "basic" and rest:
                try:
                    user, _, pw = base64.b64decode(rest.strip()).decode("utf-8", "replace").partition(":")
                except Exception:
                    continue
                hits.append(SecretHit(kind="basic-auth", name=kl,
                                      masked_value=f"{user}:{mask_secret(pw)}", location=location,
                                      where=where, detail={"username": user}, fingerprint=_fp(rest)))
            elif sl == "bearer" and rest:
                if decode_jwt(rest.strip()):
                    h = _jwt_hit(rest.strip(), location, where)
                    h.name = kl
                    hits.append(h)
                else:
                    hits.append(SecretHit(kind="bearer", name=kl, masked_value=mask_secret(rest),
                                          location=location, where=where, fingerprint=_fp(rest)))
            # provider tokens used as bearer credentials
            hits += [h for h in scan_text(rest, location, where) if h.kind.startswith("provider:")]
        elif kl in SENSITIVE_HEADERS and v:
            hits.append(SecretHit(kind="credential-field", name=kl, masked_value=mask_secret(v),
                                  location=location, where=where, fingerprint=_fp(v)))
            hits += [h for h in scan_text(v, location, where) if h.kind.startswith("provider:")]
        elif kl in ("set-cookie", "cookie", "location", "link", "refresh") or kl.startswith("x-"):
            hits += scan_text(v, location, where)
    return hits


def _leaf(name: str) -> str:
    return str(name).lower().split(".")[-1].split("[")[0]


def _scan_named_pairs(pairs, location, where) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for name, value in pairs:
        if value is None:
            continue
        value = str(value)
        if not value:
            continue
        nl = _leaf(name)
        if nl in CREDENTIAL_NAMES or (where == "resp-body" and nl in RESPONSE_SECRET_NAMES):
            hits.append(SecretHit(kind="credential-field", name=str(name),
                                  masked_value=mask_secret(value), location=location, where=where,
                                  detail={"password": nl in PASSWORD_NAMES,
                                          "jwt": bool(JWT_RE.fullmatch(value)),
                                          "placeholder": is_placeholder(value) or set(value) <= {"*", "•", "x"}},
                                  fingerprint=_fp(value)))
        elif nl in USERNAME_NAMES:
            hits.append(SecretHit(kind="username-field", name=str(name),
                                  masked_value=mask_secret(value, keep=2), location=location,
                                  where=where, fingerprint=_fp(value)))
        elif len(value) >= 24 and shannon_entropy(value) >= 4.2 and \
                re.fullmatch(r"[A-Za-z0-9+/_\-=.]+", value) and not value.isdigit():
            hits.append(SecretHit(kind="high-entropy", name=str(name),
                                  masked_value=mask_secret(value), location=location, where=where,
                                  detail={"entropy": round(shannon_entropy(value), 2)},
                                  fingerprint=_fp(value)))
    return hits


def body_pairs(ct: str, body: str) -> list[tuple[str, str]]:
    ct = (ct or "").lower()
    if "json" in ct or (body[:1] in ("{", "[") and safe_json(body) is not None):
        obj = safe_json(body)
        return flatten_json(obj) if obj is not None else []
    if "x-www-form-urlencoded" in ct and body:
        try:
            return parse_qsl(body, keep_blank_values=True)
        except ValueError:
            return []
    return []


def scan_flow(flow: Flow) -> list[SecretHit]:
    req, resp = flow.request, flow.response
    loc = f"{req.method} {req.url}"
    hits: list[SecretHit] = []
    hits += _scan_headers(req.headers, loc, "req-header")
    hits += _scan_named_pairs(req.query, loc, "req-query")
    hits += [h for h in scan_text(req.url.split("?", 1)[-1] if "?" in req.url else "", loc, "req-query")
             if h.kind.startswith("provider:") or h.kind == "jwt"]
    hits += _scan_named_pairs(req.cookies, loc, "cookie")
    hits += _scan_named_pairs(body_pairs(req.content_type, req.body), loc, "req-body")
    if is_textual(req.content_type) and req.body:
        hits += [h for h in scan_text(req.body, loc, "req-body")]
    if resp:
        hits += _scan_headers(resp.headers, loc, "resp-header")
        if is_textual(resp.mime) and resp.body:
            hits += scan_text(resp.body, loc, "resp-body")
            pairs = body_pairs(resp.mime, resp.body)
            if pairs:
                hits += [h for h in _scan_named_pairs(pairs, loc, "resp-body")
                         if h.kind in ("credential-field", "high-entropy")]
    return hits


def scan_all(flows) -> list[SecretHit]:
    """Inventory: one entry per (kind, value fingerprint, where), counting
    occurrences; the first location seen is kept."""
    merged: dict[tuple, SecretHit] = {}
    for f in flows:
        for h in scan_flow(f):
            key = (h.kind, h.name if h.kind != "jwt" else "", h.fingerprint, h.where)
            cur = merged.get(key)
            if cur is None:
                merged[key] = h
            else:
                cur.occurrences += 1
    return list(merged.values())


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------
def _jwt_weak_secret(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    dec = decode_jwt(token)
    if not dec:
        return None
    alg = str(dec.get("alg") or "").upper()
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if digest is None:
        return None
    msg = f"{parts[0]}.{parts[1]}".encode()
    sig = parts[2]
    for s in WEAK_JWT_SECRETS:
        mac = base64.urlsafe_b64encode(hmac.new(s.encode(), msg, digest).digest()).rstrip(b"=").decode()
        if hmac.compare_digest(mac, sig):
            return s
    return None


def findings_from(flows, hits: list[SecretHit] | None = None) -> list[tuple[Finding, str]]:
    """(Finding, instance-url) pairs for credential placements that are weaknesses."""
    out: list[tuple[Finding, str]] = []
    seen_jwt: set[str] = set()
    for flow in flows:
        req = flow.request
        url = req.url
        origin = req.origin + "/"
        cleartext = req.scheme == "http"
        for h in scan_flow(flow):
            prov = h.kind.split(":", 1)[1] if h.kind.startswith("provider:") else ""
            if prov:
                if h.severity == "info":
                    continue                      # test / example keys
                where_resp = h.where.startswith("resp")
                sev = h.severity
                if prov == "google_api_key" and where_resp:
                    sev = "low"                   # browser keys are public by design; restriction is the control
                if prov == "aws_access_key_id":
                    sev = "medium" if where_resp else "low"
                if prov == "url_credentials":
                    out.append((Finding(id="credentials-in-url", title="Credentials embedded in a URL",
                                        severity="high", category="secret", location=origin,
                                        evidence=f"{h.masked_value} ({h.where})",
                                        remediation="Never put user:password in URLs; they leak via logs, history and Referer.",
                                        cwe="CWE-598", owasp="A04:2021"), url))
                    continue
                title = (f"{h.name} exposed in response" if where_resp
                         else f"{h.name} sent from the client")
                out.append((Finding(
                    id=f"exposed-secret-{prov}", title=title, severity=sev, confidence="firm",
                    category="secret", location=origin,
                    evidence=f"{h.masked_value} in {h.where}",
                    remediation=("Revoke and rotate the credential, then remove it from client-visible "
                                 "code and responses; keep provider secrets server-side."),
                    cwe="CWE-200" if where_resp else "CWE-798", owasp="A02:2021" if not where_resp else "A01:2021",
                    extra={"fingerprint": h.fingerprint}), url))
            elif h.kind == "credential-field":
                if h.detail.get("placeholder"):
                    continue
                if h.where == "req-query" and _leaf(h.name) in CREDENTIAL_NAMES and not h.detail.get("jwt"):
                    out.append((Finding(id="secret-in-url", title=f"Credential '{h.name}' sent in the URL query",
                                        severity="medium", category="secret", location=_endpoint(req),
                                        evidence=f"{h.name}={h.masked_value}",
                                        remediation="Send credentials and tokens in headers or the request body; URLs are logged and leaked via Referer.",
                                        cwe="CWE-598", owasp="A04:2021"), url))
                elif h.where == "resp-body" and _leaf(h.name) in RESPONSE_SECRET_NAMES:
                    out.append((Finding(id="credential-in-response", title=f"Credential field '{h.name}' returned in a response",
                                        severity="high", category="secret", location=_endpoint(req),
                                        evidence=f"{h.name}={h.masked_value}",
                                        remediation="Never return passwords, password hashes or secrets to clients; remove the field from the API response.",
                                        cwe="CWE-200", owasp="A01:2021"), url))
                elif cleartext and h.where in ("req-body", "req-query") and h.detail.get("password"):
                    out.append((Finding(id="cleartext-credentials", title="Password submitted over cleartext HTTP",
                                        severity="high", category="transport", location=_endpoint(req),
                                        evidence=f"{h.name} posted to {req.scheme}://{req.host}",
                                        remediation="Serve login and every credential-bearing request over HTTPS only, with HSTS.",
                                        cwe="CWE-319", owasp="A02:2021"), url))
            elif h.kind == "basic-auth" and h.where == "req-header" and cleartext:
                out.append((Finding(id="cleartext-basic-auth", title="HTTP Basic credentials sent over cleartext HTTP",
                                    severity="high", category="transport", location=origin,
                                    evidence=f"Authorization: Basic {h.masked_value}",
                                    remediation="Use HTTPS for every authenticated request.",
                                    cwe="CWE-319", owasp="A02:2021"), url))
            elif h.kind == "jwt" and h.fingerprint not in seen_jwt:
                seen_jwt.add(h.fingerprint)
                out += _jwt_findings(flow, h, origin, url)
    return out


def _endpoint(req) -> str:
    from .sitemap import template
    return f"{req.origin}{template(req.path)}"


def _jwt_token_from(flow: Flow, h: SecretHit) -> str | None:
    blobs = [v for _k, v in flow.request.headers] + [flow.request.url, flow.request.body or ""]
    if flow.response:
        blobs += [v for _k, v in flow.response.headers] + [flow.response.body or ""]
    for b in blobs:
        for tok in JWT_RE.findall(b or ""):
            if _fp(tok) == h.fingerprint:
                return tok
    return None


def _jwt_findings(flow: Flow, h: SecretHit, origin: str, url: str) -> list[tuple[Finding, str]]:
    out = []
    d = h.detail or {}
    alg = str(d.get("alg") or "")
    sent_by_client = h.where.startswith("req")
    ok_resp = flow.response is not None and 200 <= flow.response.status_code < 300
    if alg.lower() == "none" or d.get("has_signature") is False:
        out.append((Finding(id="jwt-alg-none", title="Unsigned JWT (alg=none) in use",
                            severity="high" if (sent_by_client and ok_resp) else "medium",
                            confidence="firm" if (sent_by_client and ok_resp) else "tentative",
                            category="auth", location=origin,
                            evidence=f"JWT header alg={alg or 'missing'}; {'accepted with a 2xx response' if ok_resp else 'observed'}",
                            remediation="Reject unsigned tokens; pin the expected algorithm on verification.",
                            cwe="CWE-347", owasp="A02:2021"), url))
    if sent_by_client and "exp" not in d and d:
        out.append((Finding(id="jwt-no-expiry", title="JWT without an expiry (exp) claim",
                            severity="low", category="auth", location=origin,
                            evidence=f"claims: {', '.join(d.get('claims') or [])}",
                            remediation="Issue short-lived tokens with an exp claim and enforce it.",
                            cwe="CWE-613", owasp="A07:2021"), url))
    if isinstance(d.get("exp"), (int, float)) and isinstance(d.get("iat"), (int, float)) \
            and d["exp"] - d["iat"] > 7 * 86400:
        days = int((d["exp"] - d["iat"]) / 86400)
        out.append((Finding(id="jwt-long-lived", title=f"Long-lived JWT ({days} days)",
                            severity="info", category="auth", location=origin,
                            evidence=f"exp - iat = {days} days",
                            remediation="Keep access tokens short-lived; use refresh tokens for longevity.",
                            cwe="CWE-613", owasp="A07:2021"), url))
    sensitive = [c for c in (d.get("claims") or []) if c.lower() in RESPONSE_SECRET_NAMES | {"pwd", "ssn"}]
    if sensitive:
        out.append((Finding(id="jwt-sensitive-claims", title="Sensitive data in JWT claims",
                            severity="medium", category="auth", location=origin,
                            evidence=f"claims: {', '.join(sensitive)}",
                            remediation="JWT payloads are only encoded, not encrypted; keep secrets out of claims.",
                            cwe="CWE-312", owasp="A02:2021"), url))
    tok = _jwt_token_from(flow, h) if alg.upper().startswith("HS") else None
    if tok:
        weak = _jwt_weak_secret(tok)
        if weak is not None:
            out.append((Finding(id="jwt-weak-secret", title="JWT signed with a guessable secret",
                                severity="critical", confidence="certain", category="auth",
                                location=origin,
                                evidence=f"{alg} signature verifies with a well-known placeholder secret ({len(weak)} chars)",
                                remediation="Rotate the signing key to a random 256-bit secret (or switch to an asymmetric algorithm) and invalidate issued tokens.",
                                cwe="CWE-1391", owasp="A02:2021"), url))
    if h.where == "req-query":
        out.append((Finding(id="jwt-in-url", title="JWT passed in the URL",
                            severity="medium", category="auth", location=_endpoint(flow.request),
                            evidence="token in query string",
                            remediation="Send tokens in the Authorization header, never in URLs.",
                            cwe="CWE-598", owasp="A04:2021"), url))
    return out


def summarize(hits: list[SecretHit]) -> dict:
    out: dict[str, int] = {}
    for h in hits:
        out[h.kind] = out.get(h.kind, 0) + 1
    return out


__all__ = ["SecretHit", "PROVIDERS", "scan_flow", "scan_all", "scan_text", "findings_from",
           "checksum_ok", "is_placeholder", "summarize"]
