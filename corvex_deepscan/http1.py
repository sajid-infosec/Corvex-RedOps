"""HTTP/1.1 message primitives shared by the capture proxy and the senders.

Stdlib only. Parsing is deliberately strict about framing (RFC 9112) and
lenient about cosmetics, so the proxy never forwards an ambiguous message:

* a message with both ``Transfer-Encoding`` and ``Content-Length`` is framed by
  ``Transfer-Encoding`` and the ``Content-Length`` is dropped before forwarding;
* conflicting ``Content-Length`` values are rejected;
* header lines are limited in size and count.

Content decoding (gzip / deflate / br / zstd) is for *analysis copies* only —
bytes are relayed exactly as received.
"""
from __future__ import annotations

import re
import zlib
from typing import Optional

MAX_HEAD = 64 * 1024
MAX_HEADERS = 200

_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class HttpError(Exception):
    """A malformed or unsupported HTTP message."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# heads
# ---------------------------------------------------------------------------
def _decode_head(raw: bytes) -> list[str]:
    if len(raw) > MAX_HEAD:
        raise HttpError("message head too large", 431)
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    while lines and lines[-1] == "":
        lines.pop()
    return lines


def parse_headers(lines: list[str]) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for line in lines:
        if not line:
            continue
        if line[0] in " \t":
            # obsolete line folding: join to the previous value (RFC 9112 §5.2)
            if not headers:
                raise HttpError("header continuation without a header")
            k, v = headers[-1]
            headers[-1] = (k, v + " " + line.strip())
            continue
        if ":" not in line:
            raise HttpError(f"malformed header line: {line[:60]!r}")
        name, value = line.split(":", 1)
        if not _TOKEN.match(name):
            raise HttpError(f"invalid header name: {name[:60]!r}")
        headers.append((name, value.strip(" \t")))
        if len(headers) > MAX_HEADERS:
            raise HttpError("too many headers", 431)
    return headers


def parse_request_head(raw: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = _decode_head(raw)
    if not lines:
        raise HttpError("empty request")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(f"malformed request line: {lines[0][:80]!r}")
    method, target, version = parts
    if not _TOKEN.match(method):
        raise HttpError("invalid method")
    if not version.startswith("HTTP/1."):
        raise HttpError(f"unsupported protocol {version!r}", 505)
    return method, target, version, parse_headers(lines[1:])


def parse_response_head(raw: bytes) -> tuple[str, int, str, list[tuple[str, str]]]:
    lines = _decode_head(raw)
    if not lines:
        raise HttpError("empty response", 502)
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
        raise HttpError(f"malformed status line: {lines[0][:80]!r}", 502)
    try:
        status = int(parts[1])
    except ValueError:
        raise HttpError("non-numeric status code", 502) from None
    reason = parts[2] if len(parts) > 2 else ""
    return parts[0], status, reason, parse_headers(lines[1:])


def serialize_head(first_line: str, headers: list[tuple[str, str]]) -> bytes:
    out = [first_line]
    for k, v in headers:
        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            raise HttpError("CR/LF in header")
        out.append(f"{k}: {v}")
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1", "replace")


# ---------------------------------------------------------------------------
# header helpers
# ---------------------------------------------------------------------------
def hget(headers, name: str) -> Optional[str]:
    n = name.lower()
    for k, v in headers:
        if k.lower() == n:
            return v
    return None


def hall(headers, name: str) -> list[str]:
    n = name.lower()
    return [v for k, v in headers if k.lower() == n]


def hdel(headers, *names: str) -> list[tuple[str, str]]:
    drop = {n.lower() for n in names}
    return [(k, v) for k, v in headers if k.lower() not in drop]


def hset(headers, name: str, value: str) -> list[tuple[str, str]]:
    out, done = [], False
    for k, v in headers:
        if k.lower() == name.lower():
            if not done:
                out.append((k, value))
                done = True
            continue
        out.append((k, v))
    if not done:
        out.append((name, value))
    return out


HOP_BY_HOP = ("connection", "keep-alive", "proxy-connection", "proxy-authenticate",
              "proxy-authorization", "te", "trailer", "upgrade")


def connection_tokens(headers) -> set[str]:
    toks: set[str] = set()
    for v in hall(headers, "connection") + hall(headers, "proxy-connection"):
        toks |= {t.strip().lower() for t in v.split(",") if t.strip()}
    return toks


def strip_hop_by_hop(headers, keep_upgrade: bool = False) -> list[tuple[str, str]]:
    """Remove hop-by-hop headers (RFC 9110 §7.6.1), including any named in
    ``Connection``. ``keep_upgrade`` preserves ``Connection: upgrade`` +
    ``Upgrade`` for WebSocket handshakes."""
    named = connection_tokens(headers)
    drop = set(HOP_BY_HOP) | named
    if keep_upgrade:
        drop -= {"upgrade"}
    out = [(k, v) for k, v in headers if k.lower() not in drop]
    if keep_upgrade and hget(headers, "upgrade"):
        out.append(("Connection", "Upgrade"))
    return out


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------
def transfer_codings(headers) -> list[str]:
    out: list[str] = []
    for v in hall(headers, "transfer-encoding"):
        out += [t.strip().lower() for t in v.split(",") if t.strip()]
    return out


def content_length(headers) -> Optional[int]:
    vals = hall(headers, "content-length")
    if not vals:
        return None
    nums = set()
    for v in vals:
        for piece in v.split(","):
            piece = piece.strip()
            if not piece.isdigit():
                raise HttpError("invalid Content-Length")
            nums.add(int(piece))
    if len(nums) != 1:
        raise HttpError("conflicting Content-Length values")
    return nums.pop()


def request_framing(headers) -> tuple[str, int]:
    """('chunked', 0) | ('length', n) | ('none', 0) for a request."""
    te = transfer_codings(headers)
    if te:
        if te[-1] != "chunked":
            raise HttpError("request Transfer-Encoding must end with chunked", 400)
        return "chunked", 0
    cl = content_length(headers)
    if cl:
        return "length", cl
    return "none", 0


def response_framing(headers, status: int, request_method: str) -> tuple[str, int]:
    """('none', 0) | ('chunked', 0) | ('length', n) | ('close', 0)."""
    if request_method.upper() == "HEAD" or 100 <= status < 200 or status in (204, 304):
        return "none", 0
    if request_method.upper() == "CONNECT" and 200 <= status < 300:
        return "none", 0
    te = transfer_codings(headers)
    if te:
        return ("chunked", 0) if te[-1] == "chunked" else ("close", 0)
    cl = content_length(headers)
    if cl is not None:
        return "length", cl
    return "close", 0


def dechunk(data: bytes) -> tuple[bytes, bool]:
    """Decode a complete chunked body held in memory. Returns (payload, complete)."""
    out = bytearray()
    i = 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return bytes(out), False
        size_s = data[i:j].split(b";", 1)[0].strip()
        try:
            size = int(size_s, 16)
        except ValueError:
            return bytes(out), False
        i = j + 2
        if size == 0:
            return bytes(out), True
        out += data[i:i + size]
        i += size + 2
        if i > len(data):
            return bytes(out), False


# ---------------------------------------------------------------------------
# content decoding (analysis copies only)
# ---------------------------------------------------------------------------
def _brotli():
    for mod in ("brotli", "brotlicffi"):
        try:
            return __import__(mod)
        except ImportError:
            continue
    return None


def _zstd():
    try:
        from compression import zstd  # Python 3.14+
        return zstd
    except ImportError:
        pass
    try:
        import zstandard
        return zstandard
    except ImportError:
        return None


def decode_content(body: bytes, headers, limit: int = 32 * 1024 * 1024) -> tuple[bytes, str]:
    """Undo Content-Encoding for analysis. Returns (bytes, note). ``note`` is ""
    on success, else a short reason the body was left encoded (unsupported
    coding, corrupt data). Output is capped at ``limit`` (zip-bomb guard)."""
    codings = []
    for v in hall(headers, "content-encoding"):
        codings += [c.strip().lower() for c in v.split(",") if c.strip()]
    data = body
    for coding in reversed(codings):
        if coding in ("identity", ""):
            continue
        try:
            if coding in ("gzip", "x-gzip"):
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                data = d.decompress(data, limit)
            elif coding == "deflate":
                try:
                    d = zlib.decompressobj()
                    data = d.decompress(data, limit)
                except zlib.error:            # raw deflate (no zlib header)
                    d = zlib.decompressobj(-zlib.MAX_WBITS)
                    data = d.decompress(data, limit)
            elif coding == "br":
                br = _brotli()
                if br is None:
                    return body, "brotli not installed"
                data = br.decompress(data)[:limit]
            elif coding == "zstd":
                zs = _zstd()
                if zs is None:
                    return body, "zstd not installed"
                if hasattr(zs, "ZstdDecompressor"):
                    data = zs.ZstdDecompressor().decompressobj().decompress(data)[:limit]
                else:
                    data = zs.decompress(data)[:limit]
            else:
                return body, f"unsupported content-encoding {coding}"
        except Exception as exc:     # corrupt / truncated stream
            return body, f"could not decode {coding}: {type(exc).__name__}"
    return data, ""


_CHARSET = re.compile(r"charset=\"?([A-Za-z0-9._:-]+)", re.I)
_META_CHARSET = re.compile(rb"<meta[^>]+charset=[\"']?([A-Za-z0-9._:-]+)", re.I)


def to_text(data: bytes, headers) -> str:
    """Best-effort text: declared charset, then HTML meta, then UTF-8 / latin-1."""
    if not data:
        return ""
    ct = hget(headers, "content-type") or ""
    cs = None
    m = _CHARSET.search(ct)
    if m:
        cs = m.group(1)
    elif "html" in ct.lower():
        mm = _META_CHARSET.search(data[:4096])
        if mm:
            cs = mm.group(1).decode("ascii", "ignore")
    if cs:
        try:
            return data.decode(cs, "replace")
        except LookupError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def mime_of(headers) -> str:
    return (hget(headers, "content-type") or "").split(";")[0].strip().lower()


_BINARY_MIME = ("image/", "audio/", "video/", "font/", "application/octet-stream",
                "application/zip", "application/pdf", "application/x-protobuf",
                "application/grpc", "application/wasm")


def looks_binary(mime: str, data: bytes) -> bool:
    m = (mime or "").lower()
    if any(m.startswith(b) for b in _BINARY_MIME):
        return True
    if not data:
        return False
    sample = data[:1024]
    if b"\x00" in sample:
        return True
    return False
