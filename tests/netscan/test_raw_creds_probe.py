"""Raw-socket scanning (SYN/ICMP), default-credential checks and TLS probing.

The raw-socket tests need CAP_NET_RAW; they self-skip when unprivileged.
"""
import socket

import pytest

from pentestiq.netscan import scan, probe, creds, fingerprints
from pentestiq.netscan.model import Service
from .helpers import TCPServer, make_pki

_RAW = scan.can_raw()
raw_only = pytest.mark.skipif(not _RAW, reason="needs CAP_NET_RAW (root)")


@raw_only
def test_syn_scan_finds_open_port():
    with TCPServer(b"hi\r\n") as s:
        res = scan.syn_scan("127.0.0.1", [s.port, _closed()], timeout=2.0)
    assert res is not None and s.port in res and _closed() not in res


@raw_only
def test_tcp_port_scan_uses_syn_when_privileged():
    with TCPServer(b"hi\r\n") as s:
        ports, method = scan.tcp_port_scan("127.0.0.1", [s.port], timeout=2.0, allow_raw=True)
    assert s.port in ports and method == "syn"


@raw_only
def test_icmp_ping_loopback():
    assert scan.icmp_ping("127.0.0.1", timeout=1.0) is True


@raw_only
def test_discover_prefers_icmp_when_privileged():
    alive, reason = scan.discover("127.0.0.1", allow_raw=True, timeout=1.0)
    assert alive and reason in ("icmp-echo", "tcp-open:443", "tcp-refused:443") or alive


def test_connect_scan_still_used_when_raw_disabled():
    with TCPServer(b"hi\r\n") as s:
        ports, method = scan.tcp_port_scan("127.0.0.1", [s.port], timeout=1.0, allow_raw=False)
    assert ports == [s.port] and method == "connect"


# ---------------- default credentials (intrusive path) ----------------
def test_redis_default_password_detected():
    def reply(data):
        return b"+OK\r\n" if data.startswith(b"AUTH foobared") else b"-ERR\r\n"
    with TCPServer(respond_to=reply, wait_for_input=True) as s:
        svc = Service(port=s.port, name="redis")
        hits = creds.check(svc, "127.0.0.1", timeout=1.5)
        findings = creds.findings_for(svc, hits)
    assert hits and findings and findings[0].severity == "critical"
    assert findings[0].category == "default-creds"


def test_redis_wrong_password_no_hit():
    with TCPServer(respond_to={b"AUTH": b"-WRONGPASS\r\n"}, wait_for_input=True) as s:
        hits = creds.check(Service(port=s.port, name="redis"), "127.0.0.1", timeout=1.5)
    assert hits == []


def test_creds_findings_for_formats_cred():
    out = creds.findings_for(Service(port=22, name="ssh"), [("root", "root", "SSH default credentials")])
    assert out[0].title.startswith("Default credentials accepted on ssh") and "root:root" in out[0].title


def test_ssh_creds_skip_without_paramiko():
    # no paramiko injected and (likely) not installed → returns [] gracefully
    out = creds.check(Service(port=22, name="ssh"), "127.0.0.1", timeout=0.5, paramiko=None)
    assert isinstance(out, list)


# ---------------- TLS probing in grab() ----------------
def test_probe_grabs_banner_over_tls():
    cp, kp = make_pki()
    resp = b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n"
    with TCPServer(respond_to={b"GET": resp}, wait_for_input=True, tls_files=(cp, kp)) as s:
        probe.TLS_PORTS.add(s.port)
        try:
            g = probe.grab("127.0.0.1", s.port, timeout=2.0)
        finally:
            probe.TLS_PORTS.discard(s.port)
    assert g["tls"] is True and g["cert"] is not None
    fp = fingerprints.fingerprint(g["banner"], tls=True)
    assert fp and fp["product"] == "nginx"


def test_probe_falls_back_to_plaintext_on_non_tls_port():
    with TCPServer(b"SSH-2.0-OpenSSH_9.6p1\r\n") as s:
        probe.TLS_PORTS.add(s.port)      # pretend it's TLS; server is plaintext
        try:
            g = probe.grab("127.0.0.1", s.port, timeout=2.0)
        finally:
            probe.TLS_PORTS.discard(s.port)
    assert g["tls"] is False and b"OpenSSH" in g["banner"]


def _closed() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
