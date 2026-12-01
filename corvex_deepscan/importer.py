"""Import captured traffic from a HAR 1.2 file into the flow store.

A proxy-independent ingestion path: traffic exported from browser devtools,
another proxy or an earlier capture can be analyzed without running the
interceptor. Handles base64-encoded content, form ``params`` without ``text``,
and ``startedDateTime`` timestamps; refuses files above ``max_bytes``.
"""
from __future__ import annotations

import base64
import datetime as _dt
import json
import os
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import http1
from .models import CapturedRequest, CapturedResponse, Flow
from .store import FlowStore

MAX_HAR_BYTES = 512 * 1024 * 1024


def _headers(entries) -> list[tuple[str, str]]:
    return [(str(h.get("name", "")), str(h.get("value", ""))) for h in entries or []
            if isinstance(h, dict) and h.get("name")]


def _port(url: str, scheme: str) -> int:
    try:
        p = urlsplit(url).port
    except ValueError:
        p = None
    return p or (443 if scheme == "https" else 80)


def _ts(entry: dict) -> float:
    s = entry.get("startedDateTime")
    if not s:
        return 0.0
    try:
        return _dt.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def flow_from_har_entry(entry: dict) -> Flow:
    req = entry.get("request", {}) or {}
    resp = entry.get("response", {}) or {}
    url = req.get("url", "")
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    headers = _headers(req.get("headers"))
    post = req.get("postData") or {}
    body = post.get("text")
    if body is None and post.get("params"):
        body = urlencode([(p.get("name", ""), p.get("value", "")) for p in post["params"]])
    body = body or ""
    query = [(q.get("name", ""), q.get("value", "")) for q in req.get("queryString", []) or []] \
        or parse_qsl(parts.query, keep_blank_values=True)
    creq = CapturedRequest(
        method=str(req.get("method", "GET")).upper(), url=url, scheme=scheme,
        host=(parts.hostname or "").lower(), port=_port(url, scheme), path=parts.path or "/",
        query=query, headers=headers, body=body, timestamp=_ts(entry),
        http_version=str(req.get("httpVersion") or "HTTP/1.1").upper(),
        body_raw=body.encode("utf-8") if body else None)
    cresp = None
    if resp and resp.get("status"):
        content = resp.get("content", {}) or {}
        rheaders = _headers(resp.get("headers"))
        text = content.get("text", "") or ""
        raw = None
        if content.get("encoding") == "base64" and text:
            try:
                raw = base64.b64decode(text)
            except ValueError:
                raw = None
        mime = (content.get("mimeType") or http1.mime_of(rheaders) or "").split(";")[0].strip().lower()
        if raw is not None:
            decoded, _ = http1.decode_content(raw, rheaders) if http1.hget(rheaders, "content-encoding") \
                and raw[:2] == b"\x1f\x8b" else (raw, "")
            text = "" if http1.looks_binary(mime, decoded) else http1.to_text(decoded, rheaders)
        cresp = CapturedResponse(
            status_code=int(resp.get("status", 0)), reason=resp.get("statusText", "") or "",
            headers=rheaders, body=text, mime=mime, body_raw=raw,
            body_size=content.get("size") if isinstance(content.get("size"), int) and content.get("size") >= 0 else None,
            http_version=str(resp.get("httpVersion") or "HTTP/1.1").upper())
    return Flow(request=creq, response=cresp, duration_ms=float(entry.get("time", 0) or 0),
                source="har")


def import_har(path: str, store: FlowStore, max_bytes: int = MAX_HAR_BYTES) -> int:
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"HAR file is {size} bytes; the limit is {max_bytes}")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    entries = (data.get("log", {}) or {}).get("entries", []) if isinstance(data, dict) else []
    n = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        try:
            store.save_flow(flow_from_har_entry(entry))
            n += 1
        except Exception:
            continue
    return n
