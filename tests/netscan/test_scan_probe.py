"""Port scanning, discovery and service probing against loopback listeners."""
import socket

from pentestiq.netscan import scan, probe, fingerprints
from .helpers import TCPServer


def test_connect_scan_finds_open_and_skips_closed():
    with TCPServer(b"hi\r\n") as s:
        closed = _closed_port()
        found = scan.connect_scan("127.0.0.1", [s.port, closed], timeout=1.0)
        assert s.port in found and closed not in found


def test_tcp_port_scan_reports_method():
    with TCPServer(b"hi\r\n") as s:
        ports, method = scan.tcp_port_scan("127.0.0.1", [s.port], timeout=1.0, allow_raw=False)
        assert ports == [s.port] and method == "connect"


def test_discover_alive_via_open_port():
    with TCPServer(b"") as s:
        alive, reason = scan.tcp_ping("127.0.0.1", timeout=1.0, ports=[s.port])
        assert alive and "open" in reason


def test_discover_alive_via_refused_port():
    # a refused port still proves the host is up. Windows retries a refused connect
    # and reports it after about 2 s, so this test allows 3 s.
    alive, reason = scan.tcp_ping("127.0.0.1", timeout=3.0, ports=[_closed_port()])
    assert alive and "refused" in reason


def test_probe_reads_server_banner():
    with TCPServer(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n") as s:
        g = probe.grab("127.0.0.1", s.port, timeout=1.5)
        fp = fingerprints.fingerprint(g["banner"])
        assert fp["name"] == "ssh" and fp["version"] == "9.6p1"


def test_probe_triggers_http_on_silent_server():
    resp = b"HTTP/1.1 200 OK\r\nServer: nginx/1.20.1\r\n\r\n"
    with TCPServer(respond_to={b"GET": resp}, wait_for_input=True) as s:
        g = probe.grab("127.0.0.1", s.port, timeout=1.5)
        fp = fingerprints.fingerprint(g["banner"])
        assert fp and fp["product"] == "nginx"


def test_probe_ladder_identifies_nonstandard_redis_port():
    info = b"# Server\r\nredis_version:7.0.5\r\n"
    with TCPServer(respond_to={b"INFO": info}, wait_for_input=True) as s:
        g = probe.grab("127.0.0.1", s.port, timeout=1.5)     # a non-6379 port
        fp = fingerprints.fingerprint(g["banner"])
        assert fp and fp["name"] == "redis" and fp["version"] == "7.0.5"


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
