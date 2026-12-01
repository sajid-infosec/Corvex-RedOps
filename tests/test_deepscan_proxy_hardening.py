"""Deep Scan capture proxy: hardening added at integration, and the edition split.

* A request sent straight to the listener (not as a proxy request) is refused, so a
  web page that rebinds its name to the proxy cannot use it as a relay, and a name
  that resolves back to the proxy cannot make it call itself until it runs out of
  connection slots.
* Chunk sizes are parsed strictly, and the in-memory limit is checked before a
  chunk is read rather than after.
* Live intercept and match & replace (proxy/control.py, proxy/rules.py) ship with
  Premium only; Community's proxy records traffic and refuses those options.
"""
from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import corvex_deepscan
from corvex_deepscan.proxy.server import CaptureProxy, ProxyConfig

REPO = Path(__file__).resolve().parents[1]
EDITION = (REPO / "EDITION").read_text().strip().lower() if (REPO / "EDITION").exists() else ""
PROXY_DIR = Path(corvex_deepscan.__file__).parent / "proxy"


class _Origin(BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):
        _Origin.hits.append(self.path)
        body = b"origin"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def origin():
    _Origin.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture()
def proxy(tmp_path):
    started = []

    def make(**kw):
        p = CaptureProxy(ProxyConfig(port=0, confdir=str(tmp_path / "ca"), **kw))
        port = p.start_in_thread()
        started.append(p)
        return p, port
    yield make
    for p in started:
        p.stop_thread()


def _exchange(port: int, data: bytes, timeout: float = 10.0) -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(data)
        out = b""
        while b"\r\n\r\n" not in out:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
        return out
    finally:
        s.close()


def test_direct_request_is_refused_and_never_relayed(proxy, origin):
    _p, port = proxy()
    got = _exchange(port, f"GET /internal HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n"
                          f"Connection: close\r\n\r\n".encode())
    assert got.startswith(b"HTTP/1.1 400")
    assert b"not a proxy request" in got
    assert _Origin.hits == []


def test_proxy_requests_still_work(proxy, origin):
    _p, port = proxy()
    got = _exchange(port, f"GET http://127.0.0.1:{origin}/ok HTTP/1.1\r\nHost: x\r\n"
                          f"Connection: close\r\n\r\n".encode())
    assert got.startswith(b"HTTP/1.1 200")
    assert _Origin.hits == ["/ok"]


def test_name_resolving_to_the_proxy_does_not_loop(proxy, monkeypatch):
    real = socket.getaddrinfo

    def fake(host, *a, **kw):
        return real("127.0.0.1" if host == "loop.invalid" else host, *a, **kw)
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    p, port = proxy()
    t0 = time.time()
    got = _exchange(port, f"GET http://loop.invalid:{port}/x HTTP/1.1\r\nHost: x\r\n"
                          f"Connection: close\r\n\r\n".encode())
    assert got.startswith(b"HTTP/1.1 400")          # the second hop refuses it
    assert p.stats["connections"] <= 3
    assert time.time() - t0 < 5


@pytest.mark.parametrize("size_line", [b"-1", b"0x5", b"+5", b"1_0", b"5 5", b"", b"1" * 17])
def test_malformed_chunk_sizes_are_refused(proxy, origin, size_line):
    _p, port = proxy()
    got = _exchange(port, (f"POST http://127.0.0.1:{origin}/p HTTP/1.1\r\nHost: x\r\n"
                           f"Transfer-Encoding: chunked\r\n\r\n").encode()
                    + size_line + b"\r\nhello\r\n0\r\n\r\n")
    assert got.startswith(b"HTTP/1.1 400")
    assert _Origin.hits == []


def test_oversized_chunk_refused_before_it_is_buffered(proxy, origin):
    _p, port = proxy(buffer_cap=1024)
    t0 = time.time()
    # announce a 1 MiB chunk but send only a few bytes: the proxy must answer at once
    got = _exchange(port, (f"POST http://127.0.0.1:{origin}/p HTTP/1.1\r\nHost: x\r\n"
                           f"Transfer-Encoding: chunked\r\n\r\n100000\r\nabc").encode())
    assert got.startswith(b"HTTP/1.1 413")
    assert time.time() - t0 < 5
    assert _Origin.hits == []


def test_proxy_modules_match_the_edition(tmp_path):
    # One test for both editions (CI on Linux allows no skipped tests).
    assert EDITION in ("community", "premium"), EDITION
    has_control = (PROXY_DIR / "control.py").exists()
    assert has_control == (PROXY_DIR / "rules.py").exists()
    if EDITION == "premium":
        assert has_control
        from corvex_deepscan.proxy import InterceptStore
        assert InterceptStore is not None
        return
    assert not has_control                      # Community records only
    for kw in ({"control_path": str(tmp_path / "c.db")},
               {"rules": [{"target": "request_header", "match": "a", "replace": "b"}]}):
        with pytest.raises(ValueError, match="Premium"):
            CaptureProxy(ProxyConfig(port=0, confdir=str(tmp_path / "ca"), **kw))
