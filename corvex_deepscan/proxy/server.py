"""Native TLS-intercepting capture proxy (stdlib asyncio + ``cryptography``).

What it does
------------
* HTTP/1.1 forward proxy: absolute-form requests and ``CONNECT`` tunnels.
* TLS interception of ``CONNECT`` tunnels with per-host leaf certificates
  signed by the local CA (``ca.py``); the client's SNI picks the certificate.
  ALPN offers ``http/1.1`` only, so HTTP/2-capable clients fall back to 1.1.
* Plain-text tunnels (``ws://`` through ``CONNECT host:80``) are detected by
  peeking the first byte and served as HTTP.
* Pass-through hosts (``passthrough``) are tunnelled byte-for-byte: no
  interception, nothing recorded — for pinned apps or out-of-scope services.
* Recording: every intercepted exchange becomes a ``Flow`` in the store
  (bodies capped for analysis, raw bytes kept for replay). ``record`` limits
  recording to in-scope hosts.
* Live intercept (hold / edit / forward / drop) through the shared control
  store (``control.py``), and match & replace rules (``rules.py``).
* WebSocket upgrades are relayed; messages are recorded per connection.
* Upstream proxy chaining (``http://host:port``), upstream TLS verification on
  by default.

Safety
------
* Binds ``127.0.0.1`` by default. Binding anything else requires an access
  token (``Proxy-Authorization: Basic`` with the token as password, or
  ``Bearer``); start-up fails without one.
* Requests addressed to the proxy itself are refused (no loops).
* Head size, header count, connection count, idle time and buffered body size
  are bounded.
* The proxy never originates traffic: it only relays what a client sends.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import fnmatch
import hmac
import http
import ipaddress
import os
import queue
import socket
import ssl
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlsplit

from .. import http1
from ..http1 import HttpError, hdel, hget
from ..models import CapturedRequest, CapturedResponse, Flow, WsMessage
from ..utils import client_tls_context
from .ca import CertificateAuthority

try:  # live intercept and match & replace ship with the Premium edition only
    from . import rules as rules_mod
    from .control import HOLD_TIMEOUT_S, InterceptStore, parse_header_text
except ImportError:  # Community edition: the proxy records traffic, it does not edit it
    rules_mod = None
    InterceptStore = None
    parse_header_text = None
    HOLD_TIMEOUT_S = 0.0

#: shown when live intercept or match & replace is requested without the Premium modules
OPERATOR_FEATURES_HINT = ("live intercept and match & replace rules are part of the "
                          "Corvex-RedOps Premium edition")

CA_HOST = "deepscan.corvex"           # http://deepscan.corvex/ serves the CA download page
READ_CHUNK = 64 * 1024
_POLL_S = 0.3


@dataclass
class ProxyConfig:
    host: str = "127.0.0.1"
    port: int = 8083
    store_path: Optional[str] = None
    confdir: Optional[str] = None
    control_path: Optional[str] = None
    auth_token: Optional[str] = None
    upstream_proxy: Optional[str] = None
    upstream_insecure: bool = False
    upstream_ca: Optional[str] = None       # extra trust anchors (PEM); the system store stays loaded
    passthrough: list[str] = field(default_factory=list)     # host globs never intercepted
    record_include: list[str] = field(default_factory=list)  # empty = record all
    record_exclude: list[str] = field(default_factory=list)
    capture_cap: int = 5 * 1024 * 1024      # bytes per body kept in the store
    buffer_cap: int = 16 * 1024 * 1024      # bodies up to this size are held in memory
    idle_timeout: float = 120.0
    connect_timeout: float = 15.0
    max_connections: int = 512
    record_websocket: bool = True
    ws_message_cap: int = 64 * 1024
    ws_max_messages: int = 5000
    rules: list = field(default_factory=list)


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _glob(host: str, patterns) -> bool:
    h = (host or "").lower()
    return any(fnmatch.fnmatch(h, p.lower()) for p in patterns or [])


class _Recorder(threading.Thread):
    """Writes flows to the store off the event loop."""

    def __init__(self, store):
        super().__init__(daemon=True, name="deepscan-recorder")
        self.store = store
        self.q: "queue.Queue" = queue.Queue()

    def run(self):
        while True:
            item = self.q.get()
            if item is None:
                return
            kind, payload, fut = item
            try:
                if kind == "flow":
                    res = self.store.save_flow(payload)
                else:
                    fid, msgs = payload
                    self.store.save_ws_messages(fid, msgs)
                    res = None
                if fut is not None:
                    fut.get_loop().call_soon_threadsafe(_set_result, fut, res)
            except Exception as exc:  # pragma: no cover - disk full etc.
                if fut is not None:
                    fut.get_loop().call_soon_threadsafe(_set_exc, fut, exc)

    def stop(self):
        self.q.put(None)


def _set_result(fut, res):
    if not fut.done():
        fut.set_result(res)


def _set_exc(fut, exc):
    if not fut.done():
        fut.set_exception(exc)


class _Conn:
    """A stream pair plus the context of how it was reached."""

    def __init__(self, reader, writer, scheme="http", host=None, port=None):
        self.reader, self.writer = reader, writer
        self.scheme, self.host, self.port = scheme, host, port

    async def close(self):
        with contextlib.suppress(Exception):
            self.writer.close()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await asyncio.wait_for(self.writer.wait_closed(), 2)


class CaptureProxy:
    def __init__(self, config: ProxyConfig, store=None, on_flow: Optional[Callable] = None):
        self.cfg = config
        if not _is_loopback(config.host) and not config.auth_token:
            raise ValueError("binding the capture proxy to a non-loopback address requires "
                             "an access token (auth_token / --token)")
        if rules_mod is None and (config.control_path or config.rules):
            raise ValueError(OPERATOR_FEATURES_HINT)
        self.ca = CertificateAuthority(config.confdir)
        if store is None and config.store_path:
            from ..store import FlowStore
            store = FlowStore(config.store_path, body_cap=config.capture_cap)
        self.store = store
        self.on_flow = on_flow
        self.control = InterceptStore(config.control_path) if config.control_path else None
        self._recorder = _Recorder(store) if store is not None else None
        self._server: Optional[asyncio.AbstractServer] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self._ctx_cache: "OrderedDict[str, ssl.SSLContext]" = OrderedDict()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._static_rules = rules_mod.load(config.rules) if rules_mod is not None else []
        self.bound_port: Optional[int] = None
        self.stats = {"connections": 0, "flows": 0, "errors": 0}

    # ------------------------------------------------------------------ lifecycle
    async def start(self):
        self._loop = asyncio.get_running_loop()
        self._sem = asyncio.Semaphore(self.cfg.max_connections)
        if self._recorder is not None and not self._recorder.is_alive():
            self._recorder.start()
        if self.control is not None:
            self.control.set_on(False)       # never start silently holding traffic
            self.control.clear_held()
        self._server = await asyncio.start_server(
            self._handle_client, self.cfg.host, self.cfg.port,
            limit=http1.MAX_HEAD + 1024, reuse_address=True)
        self.bound_port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 3)
        if self._recorder is not None:
            self._recorder.stop()
            self._recorder.join(timeout=5)
        self.ca.cleanup()

    def run_forever(self):
        """Block until interrupted (CLI / subprocess entry point)."""
        async def main():
            await self.start()
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            import signal
            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, stop.set)
            try:
                await stop.wait()
            finally:
                await self.stop()
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(main())

    def start_in_thread(self, timeout: float = 10.0) -> int:
        """Run on a private loop in a daemon thread (tests, embedding). Returns
        the bound port."""
        ready = threading.Event()
        err: list = []

        def runner():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self.start())
            except Exception as exc:
                err.append(exc)
                ready.set()
                return
            ready.set()
            loop.run_forever()
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.run_until_complete(self.stop())
            loop.close()

        self._thread = threading.Thread(target=runner, daemon=True, name="deepscan-proxy")
        self._thread.start()
        ready.wait(timeout)
        if err:
            raise err[0]
        return self.bound_port

    def stop_thread(self):
        if self._loop is not None and self._thread is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=10)

    # ------------------------------------------------------------------ helpers
    def _rules(self) -> list:
        if rules_mod is None:
            return []
        dyn = []
        if self.control is not None:
            with contextlib.suppress(Exception):
                dyn = rules_mod.load(self.control.get_rules())
        return self._static_rules + dyn

    def _should_record(self, host: str) -> bool:
        if self.store is None:
            return False
        if _glob(host, self.cfg.record_exclude):
            return False
        return not self.cfg.record_include or _glob(host, self.cfg.record_include)

    def _check_auth(self, headers) -> bool:
        tok = self.cfg.auth_token
        if not tok:
            return True
        v = hget(headers, "proxy-authorization") or ""
        scheme, _, cred = v.partition(" ")
        if scheme.lower() == "basic":
            try:
                user_pass = base64.b64decode(cred.strip()).decode("utf-8", "replace")
            except Exception:
                return False
            return hmac.compare_digest(user_pass.partition(":")[2], tok)
        if scheme.lower() == "bearer":
            return hmac.compare_digest(cred.strip(), tok)
        return False

    def _is_self(self, host: str, port: int) -> bool:
        if port != self.bound_port:
            return False
        h = (host or "").lower().strip("[]")
        return _is_loopback(h) or h == (self.cfg.host or "").lower() or h in ("0.0.0.0", "::")

    def _server_ctx(self, host: str) -> ssl.SSLContext:
        host = (host or "localhost").lower()
        ctx = self._ctx_cache.get(host)
        if ctx is not None:
            self._ctx_cache.move_to_end(host)
            return ctx
        cert, key = self.ca.leaf_files(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])

        def sni(sslobj, server_name, _ctx):
            if server_name and server_name.lower() != host:
                with contextlib.suppress(Exception):
                    sslobj.context = self._server_ctx(server_name)
            return None
        ctx.sni_callback = sni
        self._ctx_cache[host] = ctx
        while len(self._ctx_cache) > 512:
            self._ctx_cache.popitem(last=False)
        return ctx

    def _client_ctx(self) -> ssl.SSLContext:
        ctx = client_tls_context(verify=not self.cfg.upstream_insecure, extra_ca=self.cfg.upstream_ca)
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    async def _send_simple(self, conn: _Conn, status: int, reason: str, body: str,
                           extra: Optional[list] = None, close: bool = True):
        data = body.encode("utf-8")
        with contextlib.suppress(ValueError):
            reason = http.HTTPStatus(status).phrase
        headers = [("Content-Type", "text/plain; charset=utf-8"),
                   ("Content-Length", str(len(data))), ("Cache-Control", "no-store")]
        headers += extra or []
        if close:
            headers.append(("Connection", "close"))
        with contextlib.suppress(Exception):
            conn.writer.write(http1.serialize_head(f"HTTP/1.1 {status} {reason}", headers) + data)
            await conn.writer.drain()

    async def _record(self, flow: Flow, wait: bool = False):
        self.stats["flows"] += 1
        if self.on_flow is not None:
            with contextlib.suppress(Exception):
                self.on_flow(flow)
        if self._recorder is None:
            return None
        if not wait:
            self._recorder.q.put(("flow", flow, None))
            return None
        fut = self._loop.create_future()
        self._recorder.q.put(("flow", flow, fut))
        return await fut

    # ------------------------------------------------------------------ client
    async def _handle_client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        client = f"{peer[0]}:{peer[1]}" if peer else ""
        conn = _Conn(reader, writer)
        if self._sem.locked():
            await self._send_simple(conn, 503, "Service Unavailable", "capture proxy is busy")
            await conn.close()
            return
        async with self._sem:
            self.stats["connections"] += 1
            upstreams: dict = {}
            try:
                await self._serve(conn, client, upstreams, authed=False)
            except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError,
                    ssl.SSLError, OSError):
                pass
            except Exception:  # pragma: no cover - never let one client kill the server
                self.stats["errors"] += 1
            finally:
                for up in upstreams.values():
                    await up.close()
                await conn.close()

    async def _read_head(self, reader) -> Optional[bytes]:
        try:
            return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.cfg.idle_timeout)
        except asyncio.IncompleteReadError as exc:
            if exc.partial.strip():
                raise HttpError("incomplete request head")
            return None
        except asyncio.LimitOverrunError:
            raise HttpError("request head too large", 431) from None

    async def _serve(self, conn: _Conn, client: str, upstreams: dict, authed: bool):
        while True:
            try:
                head = await self._read_head(conn.reader)
            except HttpError as exc:
                await self._send_simple(conn, exc.status, "Bad Request", str(exc))
                return
            if head is None:
                return
            try:
                method, target, version, headers = http1.parse_request_head(head)
            except HttpError as exc:
                await self._send_simple(conn, exc.status, "Bad Request", str(exc))
                return
            if not authed:
                if not self._check_auth(headers):
                    await self._send_simple(
                        conn, 407, "Proxy Authentication Required",
                        "Deep Scan capture proxy: access token required",
                        [("Proxy-Authenticate", 'Basic realm="Corvex Deep Scan"')])
                    return
                authed = True
            if method == "CONNECT":
                await self._connect(conn, target, client)
                return
            keep = await self._exchange(conn, method, target, version, headers, client, upstreams)
            if not keep:
                return

    # ------------------------------------------------------------------ CONNECT
    async def _connect(self, conn: _Conn, target: str, client: str):
        host, _, port_s = target.rpartition(":")
        host = host.strip("[]")
        try:
            port = int(port_s)
        except ValueError:
            await self._send_simple(conn, 400, "Bad Request", "CONNECT target must be host:port")
            return
        if not host or not (0 < port < 65536):
            await self._send_simple(conn, 400, "Bad Request", "invalid CONNECT target")
            return
        if self._is_self(host, port):
            await self._send_simple(conn, 508, "Loop Detected", "request addressed to the proxy itself")
            return
        conn.writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await conn.writer.drain()

        if _glob(host, self.cfg.passthrough):
            await self._tunnel_raw(conn, host, port)
            return

        is_tls, sock = await self._detach_and_peek(conn, port)
        if sock is None:
            return
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=http1.MAX_HEAD + 1024)
        proto = asyncio.StreamReaderProtocol(reader)
        try:
            if is_tls:
                transport, _ = await loop.connect_accepted_socket(
                    lambda: proto, sock=sock, ssl=self._server_ctx(host),
                    ssl_handshake_timeout=self.cfg.connect_timeout)
            else:
                transport, _ = await loop.connect_accepted_socket(lambda: proto, sock=sock)
        except (ssl.SSLError, OSError, asyncio.TimeoutError, ConnectionError):
            # client rejected our certificate (CA not installed) or went away
            with contextlib.suppress(Exception):
                sock.close()
            self.stats["errors"] += 1
            return
        writer = asyncio.StreamWriter(transport, proto, reader, loop)
        inner = _Conn(reader, writer, "https" if is_tls else "http", host, port)
        upstreams: dict = {}
        try:
            await self._serve(inner, client, upstreams, authed=True)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError,
                ssl.SSLError, OSError):
            pass
        finally:
            for up in upstreams.values():
                await up.close()
            await inner.close()

    async def _detach_and_peek(self, conn: _Conn, port: int):
        """Take the client socket away from the plain stream and decide whether
        the client speaks TLS (first byte 0x16) without consuming any bytes."""
        transport = conn.writer.transport
        raw = transport.get_extra_info("socket")
        if raw is None:
            return False, None
        transport.pause_reading()
        if conn.reader._buffer:                  # client pipelined data after CONNECT
            return False, None
        try:
            newsock = socket.socket(fileno=os.dup(raw.fileno()))
        except OSError:
            return False, None
        newsock.setblocking(False)
        transport.abort()                        # closes only the original descriptor
        loop = asyncio.get_running_loop()
        first = b""
        if sys.platform != "win32" and hasattr(loop, "add_reader"):
            ev = asyncio.Event()
            try:
                loop.add_reader(newsock.fileno(), ev.set)
                try:
                    await asyncio.wait_for(ev.wait(), self.cfg.idle_timeout)
                finally:
                    loop.remove_reader(newsock.fileno())
                first = newsock.recv(1, socket.MSG_PEEK)
            except (asyncio.TimeoutError, OSError, NotImplementedError):
                newsock.close()
                return False, None
            if not first:
                newsock.close()
                return False, None
            return first == b"\x16", newsock
        return port != 80, newsock

    async def _tunnel_raw(self, conn: _Conn, host: str, port: int):
        try:
            up = await self._open_upstream("tcp", host, port)
        except Exception:
            return
        await self._pipe_both(conn.reader, conn.writer, up.reader, up.writer)
        await up.close()

    async def _pipe_both(self, r1, w1, r2, w2, on_c2s=None, on_s2c=None):
        async def pipe(r, w, observe):
            try:
                while True:
                    data = await asyncio.wait_for(r.read(READ_CHUNK), self.cfg.idle_timeout * 5)
                    if not data:
                        break
                    if observe is not None:
                        observe(data)
                    w.write(data)
                    await w.drain()
            except (ConnectionError, asyncio.TimeoutError, OSError, ssl.SSLError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    if w.can_write_eof():
                        w.write_eof()
        await asyncio.gather(pipe(r1, w2, on_c2s), pipe(r2, w1, on_s2c))

    # ------------------------------------------------------------------ upstream
    async def _open_upstream(self, scheme: str, host: str, port: int) -> _Conn:
        loop = asyncio.get_running_loop()
        up = self.cfg.upstream_proxy
        tls = scheme == "https"
        if up:
            pu = urlsplit(up)
            phost, pport = pu.hostname, pu.port or 8080
            if scheme == "http":
                r, w = await asyncio.wait_for(asyncio.open_connection(phost, pport),
                                              self.cfg.connect_timeout)
                return _Conn(r, w, "http", host, port)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            await asyncio.wait_for(loop.sock_connect(sock, (phost, pport)), self.cfg.connect_timeout)
            req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if pu.username:
                cred = base64.b64encode(f"{pu.username}:{pu.password or ''}".encode()).decode()
                req += f"Proxy-Authorization: Basic {cred}\r\n"
            await loop.sock_sendall(sock, (req + "\r\n").encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = await asyncio.wait_for(loop.sock_recv(sock, 4096), self.cfg.connect_timeout)
                if not chunk:
                    raise ConnectionError("upstream proxy closed the connection")
                buf += chunk
                if len(buf) > http1.MAX_HEAD:
                    raise ConnectionError("upstream proxy reply too large")
            status = buf.split(b" ", 2)[1] if b" " in buf else b""
            if not status.startswith(b"2"):
                sock.close()
                raise ConnectionError(f"upstream proxy refused CONNECT ({status.decode(errors='replace')})")
            if tls:
                r, w = await asyncio.wait_for(asyncio.open_connection(
                    sock=sock, ssl=self._client_ctx(), server_hostname=host),
                    self.cfg.connect_timeout)
            else:
                r, w = await asyncio.open_connection(sock=sock)
            return _Conn(r, w, scheme, host, port)
        if tls:
            r, w = await asyncio.wait_for(asyncio.open_connection(
                host, port, ssl=self._client_ctx(), server_hostname=host,
                ssl_handshake_timeout=self.cfg.connect_timeout), self.cfg.connect_timeout)
        else:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port),
                                          self.cfg.connect_timeout)
        return _Conn(r, w, scheme, host, port)

    async def _get_upstream(self, upstreams: dict, scheme: str, host: str, port: int) -> _Conn:
        key = (scheme, host.lower(), port)
        up = upstreams.get(key)
        if up is not None and not up.reader.at_eof() and not up.writer.is_closing():
            return up
        if up is not None:
            await up.close()
        up = await self._open_upstream(scheme, host, port)
        upstreams[key] = up
        return up

    # ------------------------------------------------------------------ bodies
    async def _read_body(self, reader, framing: str, length: int, cap: int) -> tuple[bytes, bool]:
        """Read a whole body into memory up to ``cap``. Returns (body, complete).
        If the body is larger than ``cap`` the caller must stream instead —
        (partial, False) is returned with the bytes already consumed."""
        if framing == "none":
            return b"", True
        if framing == "length":
            if length > cap:
                return b"", False
            return await asyncio.wait_for(reader.readexactly(length), self.cfg.idle_timeout), True
        if framing == "chunked":
            out = bytearray()
            while True:
                line = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.cfg.idle_timeout)
                size = _chunk_size(line)
                if len(out) + size > cap:     # refuse before buffering, not after
                    raise HttpError("chunked body exceeds the in-memory limit", 413)
                if size == 0:
                    # trailers until blank line
                    while True:
                        t = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.cfg.idle_timeout)
                        if t == b"\r\n":
                            break
                    return bytes(out), True
                out += await asyncio.wait_for(reader.readexactly(size), self.cfg.idle_timeout)
                await reader.readexactly(2)
        # close-delimited
        out = bytearray()
        while True:
            data = await asyncio.wait_for(reader.read(READ_CHUNK), self.cfg.idle_timeout)
            if not data:
                return bytes(out), True
            out += data
            if len(out) > cap:
                raise HttpError("body exceeds the in-memory limit", 413)

    async def _relay_body(self, reader, writer, framing: str, length: int,
                          capture_cap: int) -> tuple[bytes, int]:
        """Stream a body from reader to writer unchanged; return (captured
        payload bytes up to cap, total payload size)."""
        cap = bytearray()
        total = 0

        def keep(b):
            nonlocal total
            total += len(b)
            room = capture_cap - len(cap)
            if room > 0:
                cap.extend(b[:room])

        if framing == "length":
            remaining = length
            while remaining:
                data = await asyncio.wait_for(reader.read(min(READ_CHUNK, remaining)),
                                              self.cfg.idle_timeout)
                if not data:
                    raise ConnectionError("body ended early")
                remaining -= len(data)
                keep(data)
                writer.write(data)
                await writer.drain()
        elif framing == "chunked":
            while True:
                line = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.cfg.idle_timeout)
                size = _chunk_size(line)
                writer.write(line)
                if size == 0:
                    while True:
                        t = await asyncio.wait_for(reader.readuntil(b"\r\n"), self.cfg.idle_timeout)
                        writer.write(t)
                        if t == b"\r\n":
                            break
                    await writer.drain()
                    break
                remaining = size
                while remaining:
                    data = await asyncio.wait_for(reader.read(min(READ_CHUNK, remaining)),
                                                  self.cfg.idle_timeout)
                    if not data:
                        raise ConnectionError("chunk ended early")
                    remaining -= len(data)
                    keep(data)
                    writer.write(data)
                writer.write(await reader.readexactly(2))
                await writer.drain()
        elif framing == "close":
            while True:
                data = await asyncio.wait_for(reader.read(READ_CHUNK), self.cfg.idle_timeout)
                if not data:
                    break
                keep(data)
                writer.write(data)
                await writer.drain()
        return bytes(cap), total

    # ------------------------------------------------------------------ intercept
    def _intercept_wanted(self, method: str, host: str, path: str) -> bool:
        if self.control is None:
            return False
        try:
            if not self.control.is_on():
                return False
            flt = self.control.get_filter()
        except Exception:
            return False
        hosts = flt.get("hosts") or []
        if hosts and not _glob(host, hosts):
            return False
        methods = [m.upper() for m in flt.get("methods") or []]
        if methods and method.upper() not in methods:
            return False
        skip_ext = flt.get("skip_extensions", [".png", ".jpg", ".jpeg", ".gif", ".svg",
                                               ".ico", ".woff", ".woff2", ".css", ".map"])
        p = path.split("?", 1)[0].lower()
        return not any(p.endswith(e) for e in skip_ext)

    async def _hold(self, method, url, headers, body: bytes):
        st = self.control
        try:
            header_text = "\n".join(f"{k}: {v}" for k, v in headers)
            hid = st.add_held(method, url, header_text, body.decode("utf-8", "replace"))
        except Exception:
            return None
        deadline = time.time() + HOLD_TIMEOUT_S
        decision = None
        while time.time() < deadline:
            try:
                decision = st.poll_decision(hid)
            except Exception:
                decision = None
            if decision is not None:
                break
            await asyncio.sleep(_POLL_S)
        with contextlib.suppress(Exception):
            st.delete(hid)
        return decision

    # ------------------------------------------------------------------ exchange
    def _ca_page(self, target: str) -> tuple[int, str, bytes, str]:
        path = urlsplit(target).path if "://" in target else target.split("?")[0]
        if path in ("/ca.pem", "/corvex-ca.pem"):
            return 200, "application/x-x509-ca-cert", self.ca.ca_pem(), "corvex-ca.pem"
        if path in ("/ca.cer", "/corvex-ca.cer"):
            from cryptography.hazmat.primitives import serialization
            return 200, "application/pkix-cert", self.ca.cert.public_bytes(
                serialization.Encoding.DER), "corvex-ca.cer"
        fp = self.ca.fingerprint_sha256()
        html = ("<!doctype html><meta charset=utf-8><title>Corvex-RedOps Deep Scan CA</title>"
                "<body style='font-family:system-ui;max-width:42em;margin:3em auto'>"
                "<h1>Deep Scan capture CA</h1><p>Install this certificate only on a browser or "
                "device you are authorized to test.</p>"
                "<p><a href='/ca.pem'>Download PEM</a> · <a href='/ca.cer'>Download DER (.cer)</a></p>"
                f"<p>SHA-256 fingerprint:<br><code>{fp}</code></p></body>")
        return 200, "text/html; charset=utf-8", html.encode(), ""

    async def _exchange(self, conn: _Conn, method, target, version, headers, client,
                        upstreams) -> bool:
        t0 = time.perf_counter()
        ts = time.time()
        # ---- where is it going?
        if "://" in target:
            u = urlsplit(target)
            scheme = (u.scheme or "http").lower()
            host = u.hostname or ""
            port = u.port or (443 if scheme == "https" else 80)
            req_target = (u.path or "/") + (f"?{u.query}" if u.query else "")
        elif conn.host:
            scheme, host, port = conn.scheme, conn.host, conn.port
            req_target = target
        else:
            # A request sent straight to the listener (origin-form, outside a CONNECT
            # tunnel) is not a proxy request. Relaying it by its Host header would let a
            # web page that rebinds its own name to this address use the proxy as a relay,
            # and a name that resolves back here would loop until every slot is used.
            await self._send_simple(conn, 400, "Bad Request",
                                    "not a proxy request: set this address as the browser's "
                                    "HTTP and HTTPS proxy")
            return False
        if scheme not in ("http", "https"):
            await self._send_simple(conn, 400, "Bad Request", f"unsupported scheme {scheme}")
            return False
        if host.lower() == CA_HOST:
            status, ctype, data, fname = self._ca_page(target)
            extra = [("Content-Type", ctype), ("Content-Length", str(len(data)))]
            if fname:
                extra.append(("Content-Disposition", f'attachment; filename="{fname}"'))
            conn.writer.write(http1.serialize_head("HTTP/1.1 200 OK", extra) + data)
            await conn.writer.drain()
            return True
        if self._is_self(host, port):
            await self._send_simple(conn, 508, "Loop Detected", "request addressed to the proxy itself")
            return False

        default_port = 443 if scheme == "https" else 80
        netloc = host if port == default_port else f"{host}:{port}"
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]" if port == default_port else f"[{host}]:{port}"
        url = f"{scheme}://{netloc}{req_target}"

        client_close = (version == "HTTP/1.0" and "keep-alive" not in http1.connection_tokens(headers)) \
            or "close" in http1.connection_tokens(headers)
        is_ws = (hget(headers, "upgrade") or "").lower() == "websocket"

        # ---- request body
        try:
            framing, length = http1.request_framing(headers)
        except HttpError as exc:
            await self._send_simple(conn, exc.status, "Bad Request", str(exc))
            return False
        if (hget(headers, "expect") or "").lower() == "100-continue":
            conn.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await conn.writer.drain()
            headers = hdel(headers, "expect")
        streaming_req = False
        body = b""
        if framing == "length" and length > self.cfg.buffer_cap:
            streaming_req = True
        else:
            try:
                body, _ = await self._read_body(conn.reader, framing, length, self.cfg.buffer_cap)
            except HttpError as exc:
                await self._send_simple(conn, exc.status, "Payload Too Large", str(exc))
                return False

        fwd_headers = http1.strip_hop_by_hop(headers, keep_upgrade=is_ws)
        edited = False
        rules = self._rules()

        # ---- live intercept (buffered requests only)
        if not streaming_req and self._intercept_wanted(method, host, req_target):
            decision = await self._hold(method, url, fwd_headers, body)
            if decision is not None:
                if decision.get("action") == "drop":
                    await self._send_simple(conn, 403, "Forbidden",
                                            "request dropped by the Deep Scan operator")
                    return False
                if decision.get("method"):
                    method = decision["method"].upper()
                if decision.get("url"):
                    nu = urlsplit(decision["url"])
                    if nu.scheme in ("http", "https") and nu.hostname:
                        scheme, host = nu.scheme, nu.hostname
                        port = nu.port or (443 if scheme == "https" else 80)
                        req_target = (nu.path or "/") + (f"?{nu.query}" if nu.query else "")
                        url = decision["url"]
                if decision.get("header_text") is not None:
                    fwd_headers = parse_header_text(decision["header_text"])
                if decision.get("body") is not None:
                    body = decision["body"].encode("utf-8")
                edited = True

        # ---- match & replace (request)
        if rules:
            line = f"{method} {req_target}"
            nl, ch = rules_mod.apply_text(rules, line, "request_line", host)
            if ch and " " in nl:
                method, req_target = nl.split(" ", 1)
                edited = True
            fwd_headers, ch = rules_mod.apply_headers(rules, fwd_headers, "request_header", host)
            edited |= ch
            if not streaming_req:
                body, ch = rules_mod.apply_bytes(rules, body, "request_body", host)
                edited |= ch

        if not streaming_req:
            fwd_headers = hdel(fwd_headers, "transfer-encoding", "content-length")
            if body or method.upper() in ("POST", "PUT", "PATCH"):
                fwd_headers = fwd_headers + [("Content-Length", str(len(body)))]
        fwd_headers = hdel(fwd_headers, "proxy-authorization", "proxy-connection")

        record = self._should_record(host)
        creq = CapturedRequest(
            method=method, url=url, scheme=scheme, host=host, port=port,
            path=req_target.split("?", 1)[0] or "/",
            query=_parse_query(req_target), headers=list(fwd_headers),
            timestamp=ts, http_version="HTTP/1.1")

        # ---- upstream
        try:
            up = await self._get_upstream(upstreams, scheme, host, port)
        except ssl.SSLCertVerificationError as exc:
            return await self._upstream_failed(conn, creq, body, record, t0, client, edited,
                                               f"upstream TLS verification failed: {exc.verify_message}")
        except (OSError, asyncio.TimeoutError, ConnectionError, ssl.SSLError) as exc:
            return await self._upstream_failed(conn, creq, body, record, t0, client, edited,
                                               f"could not reach {host}:{port}: {type(exc).__name__}: {exc}")
        line_target = url if (self.cfg.upstream_proxy and scheme == "http") else req_target
        try:
            up.writer.write(http1.serialize_head(f"{method} {line_target} HTTP/1.1", fwd_headers))
            if streaming_req:
                cap, total = await self._relay_body(conn.reader, up.writer, "length", length,
                                                    self.cfg.capture_cap)
                body_for_record, req_size = cap, total
            else:
                if body:
                    up.writer.write(body)
                body_for_record, req_size = body, len(body)
            await up.writer.drain()
            # ---- response head (skip / forward 1xx)
            while True:
                rhead = await asyncio.wait_for(up.reader.readuntil(b"\r\n\r\n"), self.cfg.idle_timeout)
                rver, status, reason, rheaders = http1.parse_response_head(rhead)
                if 100 <= status < 200 and status != 101:
                    conn.writer.write(rhead)
                    await conn.writer.drain()
                    continue
                break
        except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError,
                ssl.SSLError, HttpError, asyncio.LimitOverrunError) as exc:
            upstreams.pop((scheme, host.lower(), port), None)
            await up.close()
            return await self._upstream_failed(conn, creq, body, record, t0, client, edited,
                                               f"upstream error: {type(exc).__name__}: {exc}")

        creq.body_raw = body_for_record[: self.cfg.capture_cap]
        creq.body_size = req_size
        creq.body = _text_for(body_for_record, fwd_headers, http1.mime_of(fwd_headers))
        creq.body_truncated = req_size > len(body_for_record)

        # ---- websocket upgrade
        if status == 101 and is_ws:
            out_headers = list(rheaders)
            conn.writer.write(http1.serialize_head(f"HTTP/1.1 101 {reason}", out_headers))
            await conn.writer.drain()
            cresp = CapturedResponse(status_code=101, reason=reason, headers=list(rheaders),
                                     http_version=rver, timestamp=time.time(), body_size=0)
            flow = Flow(request=creq, response=cresp, duration_ms=(time.perf_counter() - t0) * 1000,
                        source="capture", edited=edited, client=client, tags=["websocket"])
            fid = await self._record(flow, wait=True) if record else None
            await self._ws_relay(conn, up, fid if record else None)
            upstreams.pop((scheme, host.lower(), port), None)
            return False

        # ---- response body
        try:
            rframing, rlength = http1.response_framing(rheaders, status, method)
        except HttpError as exc:
            await self._send_simple(conn, 502, "Bad Gateway", f"upstream sent an invalid response: {exc}")
            upstreams.pop((scheme, host.lower(), port), None)
            await up.close()
            return False
        resp_rules = [r for r in rules if r.target in ("response_header", "response_body")
                      and r.applies_to(host)]
        out_headers = http1.strip_hop_by_hop(rheaders)
        up_close = rframing == "close" or "close" in http1.connection_tokens(rheaders)
        buffered = bool(resp_rules) and (rframing != "length" or rlength <= self.cfg.buffer_cap)
        try:
            if buffered:
                rbody, _ = await self._read_body(up.reader, rframing, rlength, self.cfg.buffer_cap)
                out_headers, ch = rules_mod.apply_headers(resp_rules, out_headers, "response_header", host)
                if any(r.target == "response_body" for r in resp_rules):
                    plain, note = http1.decode_content(rbody, out_headers)
                    if not note:
                        nb, chb = rules_mod.apply_bytes(resp_rules, plain, "response_body", host)
                        if chb:
                            rbody = nb
                            out_headers = hdel(out_headers, "content-encoding")
                out_headers = hdel(out_headers, "transfer-encoding", "content-length")
                if rframing != "none":
                    out_headers.append(("Content-Length", str(len(rbody))))
                if client_close:
                    out_headers.append(("Connection", "close"))
                conn.writer.write(http1.serialize_head(f"HTTP/1.1 {status} {reason}", out_headers) + rbody)
                await conn.writer.drain()
                rcap, rsize = rbody[: self.cfg.capture_cap], len(rbody)
                close_client = client_close
            else:
                hdrs = list(out_headers)
                if rframing == "chunked":
                    hdrs = hdel(hdrs, "content-length", "transfer-encoding") + [
                        ("Transfer-Encoding", "chunked")]
                close_client = client_close or rframing == "close"
                if close_client:
                    hdrs.append(("Connection", "close"))
                conn.writer.write(http1.serialize_head(f"HTTP/1.1 {status} {reason}", hdrs))
                rcap, rsize = await self._relay_body(up.reader, conn.writer, rframing, rlength,
                                                     self.cfg.capture_cap)
                await conn.writer.drain()
        except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError,
                ssl.SSLError, HttpError, asyncio.LimitOverrunError) as exc:
            upstreams.pop((scheme, host.lower(), port), None)
            await up.close()
            self.stats["errors"] += 1
            if record:
                cresp = CapturedResponse(status_code=status, reason=reason, headers=list(rheaders),
                                         http_version=rver, mime=http1.mime_of(rheaders),
                                         timestamp=time.time())
                await self._record(Flow(request=creq, response=cresp,
                                        duration_ms=(time.perf_counter() - t0) * 1000,
                                        error=f"response relay interrupted: {type(exc).__name__}",
                                        edited=edited, client=client))
            return False

        if up_close:
            upstreams.pop((scheme, host.lower(), port), None)
            await up.close()

        if record:
            mime = http1.mime_of(rheaders)
            cresp = CapturedResponse(
                status_code=status, reason=reason, headers=list(rheaders), mime=mime,
                http_version=rver, timestamp=time.time(), body_raw=rcap, body_size=rsize,
                body_truncated=rsize > len(rcap))
            cresp.body = _text_for(rcap, rheaders, mime)
            await self._record(Flow(request=creq, response=cresp,
                                    duration_ms=(time.perf_counter() - t0) * 1000,
                                    source="capture", edited=edited, client=client))
        return not close_client

    async def _upstream_failed(self, conn, creq, body, record, t0, client, edited, msg) -> bool:
        self.stats["errors"] += 1
        await self._send_simple(conn, 502, "Bad Gateway", f"Corvex Deep Scan proxy: {msg}")
        if record:
            creq.body_raw = body[: self.cfg.capture_cap]
            creq.body = _text_for(body, creq.headers, http1.mime_of(creq.headers))
            await self._record(Flow(request=creq, response=None,
                                    duration_ms=(time.perf_counter() - t0) * 1000,
                                    error=msg, edited=edited, client=client))
        return False

    # ------------------------------------------------------------------ websocket
    async def _ws_relay(self, conn: _Conn, up: _Conn, flow_id: Optional[int]):
        msgs: list[WsMessage] = []
        parsers = {}
        if flow_id is not None and self.cfg.record_websocket:
            def sink(m: WsMessage):
                if len(msgs) < self.cfg.ws_max_messages:
                    msgs.append(m)
            parsers["c2s"] = _WsObserver("c2s", sink, self.cfg.ws_message_cap)
            parsers["s2c"] = _WsObserver("s2c", sink, self.cfg.ws_message_cap)
        await self._pipe_both(conn.reader, conn.writer, up.reader, up.writer,
                              on_c2s=parsers["c2s"].feed if parsers else None,
                              on_s2c=parsers["s2c"].feed if parsers else None)
        await up.close()
        if msgs and flow_id is not None and self._recorder is not None:
            self._recorder.q.put(("ws", (flow_id, msgs), None))


class _WsObserver:
    """Parses RFC 6455 frames from a byte stream without altering it."""

    def __init__(self, direction: str, sink, cap: int):
        self.direction, self.sink, self.cap = direction, sink, cap
        self.buf = bytearray()
        self.frag_op = None
        self.frag = bytearray()
        self.frag_len = 0
        self.broken = False

    def feed(self, data: bytes):
        if self.broken:
            return
        self.buf += data
        try:
            while self._one():
                pass
        except Exception:
            self.broken = True

    def _one(self) -> bool:
        b = self.buf
        if len(b) < 2:
            return False
        fin, op = b[0] & 0x80, b[0] & 0x0F
        masked, ln = b[1] & 0x80, b[1] & 0x7F
        i = 2
        if ln == 126:
            if len(b) < 4:
                return False
            ln = int.from_bytes(b[2:4], "big"); i = 4
        elif ln == 127:
            if len(b) < 10:
                return False
            ln = int.from_bytes(b[2:10], "big"); i = 10
        mask = b""
        if masked:
            if len(b) < i + 4:
                return False
            mask = bytes(b[i:i + 4]); i += 4
        if len(b) < i + ln:
            if ln > 64 * 1024 * 1024:
                self.broken = True
            return False
        payload = bytes(b[i:i + ln])
        del b[: i + ln]
        if mask:
            payload = bytes(c ^ mask[k % 4] for k, c in enumerate(payload[: self.cap]))
        else:
            payload = payload[: self.cap]
        if op == 0:                                   # continuation
            if self.frag_op is not None:
                self.frag += payload[: max(0, self.cap - len(self.frag))]
                self.frag_len += ln
                if fin:
                    self._emit(self.frag_op, bytes(self.frag), self.frag_len)
                    self.frag_op, self.frag, self.frag_len = None, bytearray(), 0
            return True
        if op in (1, 2) and not fin:
            self.frag_op, self.frag, self.frag_len = op, bytearray(payload), ln
            return True
        self._emit(op, payload, ln)
        return True

    def _emit(self, op: int, payload: bytes, length: int):
        if op == 1:
            text = payload.decode("utf-8", "replace")
        else:
            text = base64.b64encode(payload).decode("ascii")
        self.sink(WsMessage(direction=self.direction, opcode=op, payload=text, length=length,
                            truncated=length > len(payload)))


def _chunk_size(line: bytes) -> int:
    """Size from a chunk-size line (RFC 9112 7.1): hex digits only, no sign,
    prefix or separator, at most 16 of them. Anything else is a framing error."""
    s = line.split(b";", 1)[0].strip()
    if not s or len(s) > 16 or s.strip(b"0123456789abcdefABCDEF"):
        raise HttpError("invalid chunk size", 400)
    return int(s, 16)


def _parse_query(target: str) -> list[tuple[str, str]]:
    from urllib.parse import parse_qsl
    q = target.split("?", 1)[1] if "?" in target else ""
    try:
        return parse_qsl(q, keep_blank_values=True)
    except ValueError:
        return []


def _text_for(data: bytes, headers, mime: str) -> str:
    if not data:
        return ""
    decoded, _note = http1.decode_content(data, headers)
    if http1.looks_binary(mime, decoded):
        return ""
    return http1.to_text(decoded, headers)


def run_proxy(store_path: str, host: str = "127.0.0.1", port: int = 8083,
              confdir: str | None = None, control_path: str | None = None,
              auth_token: str | None = None, **kw) -> None:
    """Run the capture proxy until interrupted. Blocks."""
    cfg = ProxyConfig(host=host, port=port, store_path=store_path, confdir=confdir,
                      control_path=control_path, auth_token=auth_token, **kw)
    CaptureProxy(cfg).run_forever()
