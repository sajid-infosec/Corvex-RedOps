"""Build a parameter catalog across all flows and flag reflected inputs.

Reflection is a passive indicator only: if a submitted parameter value appears
verbatim in the response body, that endpoint/param is worth active testing for
XSS / injection. The engine never sends a payload here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from ..models import Flow
from ..utils import flatten_json, is_textual, safe_json


@dataclass
class ParamRecord:
    name: str
    sources: set = field(default_factory=set)      # query / body-form / body-json / cookie
    endpoints: set = field(default_factory=set)    # endpoints where it appears
    example: str = ""
    reflected_at: set = field(default_factory=set)  # endpoints where value reflected

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "sources": sorted(self.sources),
            "endpoints": sorted(self.endpoints),
            "example": self.example,
            "reflected": sorted(self.reflected_at),
        }


def _request_params(req) -> list[tuple[str, str, str]]:
    """Return (name, value, source) across query, form body and json body."""
    out = [(k, v, "query") for k, v in req.query]
    ct = req.content_type
    if "json" in ct:
        obj = safe_json(req.body)
        if obj is not None:
            out += [(k, v, "body-json") for k, v in flatten_json(obj)]
    elif "x-www-form-urlencoded" in ct and req.body:
        out += [(k, v, "body-form") for k, v in parse_qsl(req.body, keep_blank_values=True)]
    out += [(k, v, "cookie") for k, v in req.cookies]
    return out


_SENSITIVE = {"password", "passwd", "pwd", "pass", "passphrase", "secret", "client_secret", "token",
              "access_token", "refresh_token", "id_token", "api_key", "apikey", "api-key", "auth_token",
              "session", "sessionid", "session_id", "sid", "csrf", "csrf_token", "_csrf", "pin", "otp",
              "private_key", "authorization", "jwt", "code", "ssn", "card", "cardnumber", "cvv"}


def _example(name: str, value: str) -> str:
    from ..utils import JWT_RE, mask_secret
    n = name.lower()
    if n in _SENSITIVE or any(k in n for k in ("pass", "secret", "token", "session", "key")) \
            or JWT_RE.search(value):
        return mask_secret(value)
    return value[:80]


_COMMON = {"true", "false", "null", "none", "undefined", "asc", "desc", "json", "html",
           "index", "default", "en-us", "english", "search", "login", "submit"}


def _distinctive(value) -> bool:
    v = str(value or "")
    if len(v) < 5 or v.lower() in _COMMON:
        return False
    if v.isdigit() and len(v) < 8:
        return False
    return any(c.isalpha() for c in v) or len(v) >= 8


def build_catalog(flows: list[Flow]) -> dict[str, ParamRecord]:
    catalog: dict[str, ParamRecord] = {}
    for flow in flows:
        req, resp = flow.request, flow.response
        ep = req.endpoint
        body = resp.body if (resp and is_textual(resp.mime)) else ""
        for name, value, source in _request_params(req):
            leaf = str(name).split(".")[-1].split("[")[0]
            rec = catalog.setdefault(leaf, ParamRecord(name=leaf))
            rec.sources.add(source)
            rec.endpoints.add(ep)
            if value and not rec.example:
                rec.example = _example(leaf, str(value))
            # passive reflection check — only distinctive values count: a value
            # like "1", "true" or "en" appears in most pages by coincidence.
            if body and _distinctive(value) and value in body:
                rec.reflected_at.add(ep)
    return catalog


def reflected_params(catalog: dict[str, ParamRecord]) -> list[ParamRecord]:
    return [r for r in catalog.values() if r.reflected_at]
