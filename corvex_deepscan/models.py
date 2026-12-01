"""Serializable capture model, decoupled from any specific capture source.

The analysis layer consumes these objects, so flows can come from the native
capture proxy, a HAR import, the Repeater/Intruder senders, or any other source
without the analyzers knowing or caring.

``body`` is always decoded text (content-encoding removed, best-effort charset
decode) because the analyzers work on text. ``body_raw`` optionally keeps the
exact entity bytes as they crossed the wire (still content-encoded) so a
Repeater send or an export can reproduce binary payloads faithfully.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from .utils import header_get, parse_cookie_header, parse_set_cookie


@dataclass
class CapturedRequest:
    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: list[tuple[str, str]] = field(default_factory=list)
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    body_truncated: bool = False
    timestamp: float = field(default_factory=time.time)
    http_version: str = "HTTP/1.1"
    body_raw: Optional[bytes] = None
    body_size: Optional[int] = None      # full entity size on the wire (even when truncated)

    @property
    def cookies(self) -> list[tuple[str, str]]:
        return parse_cookie_header(header_get(self.headers, "cookie") or "")

    @property
    def content_type(self) -> str:
        return (header_get(self.headers, "content-type") or "").split(";")[0].strip()

    @property
    def endpoint(self) -> str:
        """Stable key for grouping: METHOD scheme://host[:port]/path (no query)."""
        return f"{self.method} {self.scheme}://{self.host}:{self.port}{self.path}"

    @property
    def origin(self) -> str:
        default = 443 if self.scheme == "https" else 80
        netloc = self.host if self.port in (None, default) else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}"


@dataclass
class CapturedResponse:
    status_code: int
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    body_truncated: bool = False
    mime: str = ""
    timestamp: float = field(default_factory=time.time)
    http_version: str = "HTTP/1.1"
    body_raw: Optional[bytes] = None
    body_size: Optional[int] = None

    @property
    def set_cookies(self) -> list[dict]:
        from .utils import header_all
        return [parse_set_cookie(v) for v in header_all(self.headers, "set-cookie")]


@dataclass
class WsMessage:
    """One WebSocket message observed on an upgraded connection."""
    direction: str            # "c2s" (client to server) | "s2c"
    opcode: int               # 1 text, 2 binary, 8 close, 9 ping, 10 pong
    payload: str              # text, or base64 for binary
    length: int
    truncated: bool = False
    timestamp: float = field(default_factory=time.time)


@dataclass
class Flow:
    request: CapturedRequest
    response: Optional[CapturedResponse] = None
    id: Optional[int] = None
    duration_ms: float = 0.0
    source: str = "capture"   # capture | har | replay | fuzz | import
    error: str = ""           # upstream/transport error when there is no response
    edited: bool = False      # request was modified in the intercept queue
    client: str = ""          # client address seen by the proxy
    tags: list[str] = field(default_factory=list)
    notes: str = ""
