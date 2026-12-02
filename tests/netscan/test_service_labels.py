"""Network scan fixes from the live run on a workstation and a lab network.

* discovery tries its ports at the same time, so a silent address costs one timeout;
* a redirect to the same service (``302 Location: /login``) is followed once so the
  login page's title can name the application;
* a SOCKS proxy that answers HTTP, a FastAPI 404 without a Server header and a
  Grafana login page are named;
* page titles keep their UTF-8 characters (an em dash was shown as three letters).
"""
from __future__ import annotations

import socket
import sys
import threading
import time

import pytest

from pentestiq.netscan import probe, scan
from pentestiq.netscan.fingerprints import fingerprint


# ------------------------------------------------------------------ discovery

def _silent_port():
    """A port whose accept queue is full: Linux drops new connection attempts, like a
    filtered port or an address with nothing behind it."""
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(0)
    port = lst.getsockname()[1]
    fill = []
    for _ in range(3):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex(("127.0.0.1", port))
        fill.append(c)
    time.sleep(0.2)
    return lst, fill, port


@pytest.fixture
def silent_ports():
    held = [_silent_port() for _ in range(5)]
    yield [h[2] for h in held]
    for lst, fill, _ in held:
        for c in fill:
            c.close()
        lst.close()


linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"),
                                reason="dropping SYNs on a full accept queue is Linux behaviour")


@linux_only
def test_silent_address_costs_one_timeout(silent_ports):
    t = time.monotonic()
    alive, reason = scan.tcp_ping("127.0.0.1", timeout=0.6, ports=silent_ports)
    took = time.monotonic() - t
    assert (alive, reason) == (False, "no-response")
    assert took < 1.5            # was 0.6 s per port: 3 s for five ports


@linux_only
def test_an_open_port_answers_without_waiting_for_silent_ones(silent_ports):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    try:
        port = srv.getsockname()[1]
        t = time.monotonic()
        alive, reason = scan.tcp_ping("127.0.0.1", timeout=2.0, ports=silent_ports + [port])
        assert (alive, reason) == (True, f"tcp-open:{port}")
        assert time.monotonic() - t < 1.0
    finally:
        srv.close()


def test_closed_port_still_means_alive():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    alive, reason = scan.tcp_ping("127.0.0.1", timeout=3.0, ports=[port])
    assert (alive, reason) == (True, f"tcp-refused:{port}")


# ------------------------------------------------------------------ redirects

class _Http:
    """A tiny HTTP server: ``routes`` maps a path to the raw response bytes."""

    def __init__(self, routes):
        self.routes = routes
        self.paths: list[str] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                c.settimeout(5)
                try:
                    req = c.recv(4096).decode("latin-1")
                except OSError:
                    continue
                path = req.split(" ")[1] if req.count(" ") >= 2 else "/"
                self.paths.append(path)
                body = self.routes.get(path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                c.sendall(body.replace(b"{port}", str(self.port).encode()))

    def close(self):
        self.stop = True
        self.sock.close()


GRAFANA_LOGIN = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n"
                 b"<!DOCTYPE html><html><head><meta charset=\"utf-8\" />\r\n"
                 b"<title>Grafana</title></head><body></body></html>")


def _redirect(location: bytes) -> bytes:
    return (b"HTTP/1.1 302 Found\r\nContent-Type: text/html; charset=utf-8\r\nLocation: " + location +
            b"\r\nContent-Length: 29\r\n\r\n<a href=\"/login\">Found</a>.\n\n")


@pytest.mark.parametrize("location", [b"/login", b"http://127.0.0.1:{port}/login"])
def test_redirect_to_the_same_service_is_followed_once(location):
    srv = _Http({"/": _redirect(location), "/login": GRAFANA_LOGIN})
    try:
        out = probe.grab("127.0.0.1", srv.port, timeout=1.0, trigger=b"__HTTP__")
        fp = fingerprint(out["banner"])
        assert fp["name"] == "http" and fp["product"] == "Grafana"
        assert srv.paths == ["/", "/login"]
    finally:
        srv.close()


@pytest.mark.parametrize("location", [b"http://example.com/login", b"//example.com/login",
                                      b"http://127.0.0.1:1/login", b"https://127.0.0.1:{port}/login"])
def test_redirect_elsewhere_is_not_followed(location):
    srv = _Http({"/": _redirect(location), "/login": GRAFANA_LOGIN})
    try:
        out = probe.grab("127.0.0.1", srv.port, timeout=1.0, trigger=b"__HTTP__")
        assert out["banner"].startswith(b"HTTP/1.1 302")
        assert srv.paths == ["/"]
    finally:
        srv.close()


def test_redirect_path_rejects_odd_characters():
    data = _redirect(b"/lo gin\x01")
    assert probe._redirect_path(data, "127.0.0.1", 80, None, False) is None
    assert probe._redirect_path(_redirect(b"/"), "127.0.0.1", 80, None, False) is None


# ------------------------------------------------------------------ labels

def test_socks_proxy_answering_http_is_named():
    banner = (b"HTTP/1.0 501 Tor is not an HTTP Proxy\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n"
              b"<html><head><title>This is a SOCKS Proxy, Not An HTTP Proxy</title></head></html>")
    fp = fingerprint(banner)
    assert (fp["name"], fp["product"]) == ("socks", "Tor SOCKS proxy")


def test_fastapi_404_without_server_header_is_named():
    banner = (b"HTTP/1.1 404 Not Found\r\ndate: Wed, 02 Dec 2026 03:13:16 GMT\r\ncontent-length: 22\r\n"
              b"content-type: application/json\r\n\r\n{\"detail\":\"Not Found\"}")
    fp = fingerprint(banner)
    assert (fp["name"], fp["product"]) == ("http", "FastAPI")


def test_plain_json_404_is_not_fastapi():
    banner = (b"HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\n\r\n{\"error\":\"Not Found\"}")
    assert fingerprint(banner)["product"] == "HTTP server"


def test_title_keeps_utf8_and_entities():
    banner = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
              "<title>Corvex-RedOps — VAPT &amp; more</title>").encode("utf-8")
    assert fingerprint(banner)["extrainfo"] == "Corvex-RedOps — VAPT & more"


def test_latin1_title_is_left_as_is():
    banner = b"HTTP/1.1 200 OK\r\n\r\n<title>Caf\xe9</title>"
    assert fingerprint(banner)["extrainfo"] == "Café"
