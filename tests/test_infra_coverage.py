"""L-7: infrastructure scans cover more ports and name what runs on them.

The baseline infra scan saw only a default port list (services on 55432 and
8101-8103 were missed), named services by port number, and did no version or
HTTP probing. The native scanner probes services; what remained:
  * the default list was 124 curated ports — now every well-known port too;
  * a thorough scan of one host now covers every TCP port;
  * any HTTP Server header gives product and version, the page title is kept,
    and a Tomcat connector ("Apache-Coyote") is no longer called Apache httpd.
"""
from __future__ import annotations

import socket
import threading
import time

from pentestiq.engine import build_scope_and_assets
from pentestiq.netscan import NetScanner, ScanOptions
from pentestiq.netscan.fingerprints import fingerprint
from pentestiq.netscan.ports import TOP_TCP, resolve_ports


def test_default_ports_cover_every_well_known_port_and_the_curated_list():
    tcp, _ = resolve_ports("top")
    assert set(range(1, 1025)) <= set(tcp)
    assert set(TOP_TCP) <= set(tcp)
    assert tcp[: len(TOP_TCP)] == TOP_TCP            # curated, most likely ports first
    assert len(tcp) == len(set(tcp))


def _assets(target, deep):
    _, assets = build_scope_and_assets({"scope": {"in_scope": [target]}, "deep": deep})
    return assets[0].metadata


def test_thorough_scan_of_one_host_covers_every_tcp_port():
    assert _assets("infra=10.0.0.5", deep=True).get("port_profile") == "all"
    assert "port_profile" not in _assets("infra=10.0.0.5", deep=False)


def test_thorough_scan_of_a_range_keeps_the_default_ports():
    for target in ("infra=10.0.0.0/24", "infra=10.0.0.1-20"):
        assert "port_profile" not in _assets(target, deep=True)


def test_http_server_header_gives_product_and_version():
    def fp(server):
        r = fingerprint(f"HTTP/1.1 200 OK\r\nServer: {server}\r\n\r\n".encode())
        return r["product"], r["version"]
    assert fp("SimpleHTTP/0.6 Python/3.12.3") == ("SimpleHTTP", "0.6")
    assert fp("cloudflare") == ("cloudflare", "")
    assert fp("Apache-Coyote/1.1") == ("Apache-Coyote", "1.1")    # not Apache httpd
    assert fp("Apache/2.4.58 (Ubuntu)") == ("Apache httpd", "2.4.58")
    assert fp("Apache") == ("Apache httpd", "")


def test_page_title_is_kept_as_service_detail():
    r = fingerprint(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<html><title>\n  Shop \n Admin </title>")
    assert r["extrainfo"] == "Shop Admin"


def _split_http_server():
    """Headers first, the body a moment later (as many servers send it)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                c.settimeout(2)
                try:
                    c.recv(4096)
                except socket.timeout:
                    pass
                body = b"<html><head><title>Inventory Console</title></head></html>"
                c.sendall(b"HTTP/1.0 200 OK\r\nServer: Acme-Web/3.1\r\nContent-Type: text/html\r\n"
                          b"Content-Length: %d\r\n\r\n" % len(body))
                time.sleep(0.1)
                c.sendall(body)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv, stop


def test_scan_names_an_http_service_on_an_unusual_port():
    srv, stop = _split_http_server()
    port = srv.getsockname()[1]
    try:
        opts = ScanOptions(tcp_ports=[port], scan_udp=False, allow_raw=False, allow_loopback=True)
        res = NetScanner(opts).scan(["127.0.0.1"])
        svc = next(s for h in res.hosts for s in h.services if s.port == port)
        assert (svc.name, svc.product, svc.version) == ("http", "Acme-Web", "3.1")
        assert svc.extrainfo == "Inventory Console"
    finally:
        stop.set()
        srv.close()
