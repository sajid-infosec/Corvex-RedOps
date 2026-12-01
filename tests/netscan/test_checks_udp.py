"""Read-only protocol checks and UDP amplification checks against loopback servers."""
import socket
import struct

from pentestiq.netscan import checks, udp
from pentestiq.netscan.model import HostResult, Service
from .helpers import TCPServer, UDPServer


def _host(ip="127.0.0.1"):
    return HostResult(host=ip, ip=ip, alive=True)


def test_unauthenticated_redis_is_critical():
    with TCPServer(respond_to={b"INFO": b"# Server\r\nredis_version:6.2.6\r\nos:Linux\r\n"},
                   wait_for_input=True) as s:
        svc = Service(port=s.port, name="redis", product="Redis", version="6.2.6")
        out = checks.run(_host(), svc, timeout=1.5)
    assert any(f.category == "unauth-access" and f.severity == "critical" for f in out)


def test_redis_protected_mode_is_low():
    with TCPServer(respond_to={b"INFO": b"-DENIED Redis is running in protected mode\r\n"},
                   wait_for_input=True) as s:
        svc = Service(port=s.port, name="redis")
        out = checks.run(_host(), svc, timeout=1.5)
    assert any(f.severity == "low" for f in out) and not any(f.severity == "critical" for f in out)


def test_unauthenticated_mongodb():
    def reply(data):
        # answer any OP_MSG/OP_QUERY with an isMaster-ish doc
        body = b"ismaster\x00maxWireVersion\x00"
        return struct.pack("<iiii", 16 + len(body), 1, 1, 1) + body
    with TCPServer(respond_to=reply, wait_for_input=True) as s:
        svc = Service(port=s.port, name="mongodb")
        out = checks.run(_host(), svc, timeout=1.5)
    assert any(f.category == "unauth-access" for f in out)


def test_docker_api_exposed_is_critical():
    resp = (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n'
            b'{"Version":"24.0.5","ApiVersion":"1.43"}')
    with TCPServer(respond_to={b"GET /version": resp}, wait_for_input=True) as s:
        svc = Service(port=s.port, name="docker")
        out = checks.run(_host(), svc, timeout=1.5)
    assert any(f.severity == "critical" and "Docker" in f.title for f in out)


def test_cleartext_telnet_flagged():
    svc = Service(port=23, name="telnet")
    out = checks.run(_host(), svc, timeout=0.5)
    assert any(f.category == "cleartext-service" for f in out)


def test_sensitive_port_exposure_scaled_by_reachability():
    svc = Service(port=3306, name="mysql", product="MySQL", version="8.0.30")
    pub = checks.run(_host(), svc, timeout=0.5, host_is_global=True)
    prv = checks.run(_host(), svc, timeout=0.5, host_is_global=False)
    sev_pub = next(f.severity for f in pub if f.category == "exposed-service")
    sev_prv = next(f.severity for f in prv if f.category == "exposed-service")
    assert sev_pub == "high" and sev_prv == "medium"


def test_anonymous_ftp_login():
    def reply(data):
        if data.startswith(b"USER"):
            return b"331 Please specify the password.\r\n"
        if data.startswith(b"PASS"):
            return b"230 Login successful.\r\n"
        return b"220 (vsFTPd 3.0.3)\r\n"
    with TCPServer(b"220 (vsFTPd 3.0.3)\r\n", respond_to=reply) as s:
        svc = Service(port=s.port, name="ftp", product="vsftpd", version="3.0.3")
        out = checks.run(_host(), svc, timeout=1.5)
    assert any(f.category == "weak-auth" and "Anonymous" in f.title for f in out)


# ---------------- UDP ----------------
def _udp_svc(name, port):
    return Service(port=port, proto="udp", state="open", name=name)


def test_udp_scan_detects_answering_port():
    with UDPServer(lambda d: b"\xab\xcd\x81\x80" + b"\x00" * 8) as s:
        services = udp.scan_udp("127.0.0.1", [s.port], timeout=1.0)
    assert services and services[0].port == s.port and services[0].state == "open"


def test_udp_dns_open_recursion():
    def responder(data):
        return b"\xab\xcd\x81\x80" + b"\x00" * 8          # QR+RA set → recursion available
    with UDPServer(responder) as s:
        out = udp.amplification_checks("127.0.0.1", [_udp_svc("dns", s.port)], timeout=1.0)
    assert any(f.title.startswith("Open DNS resolver") for f in out)


def test_udp_ntp_monlist():
    def responder(data):
        return b"\x00" * 440 if data[:1] == b"\x17" else b"\x1c" + b"\x00" * 47
    with UDPServer(responder) as s:
        out = udp.amplification_checks("127.0.0.1", [_udp_svc("ntp", s.port)], timeout=1.0)
    assert any("monlist" in f.title for f in out)


def test_udp_snmp_public():
    with UDPServer(lambda d: b"\x30\x26" + b"\x00" * 20) as s:
        out = udp.amplification_checks("127.0.0.1", [_udp_svc("snmp", s.port)], timeout=1.0)
    assert any("public" in f.title for f in out)


def test_udp_no_response_no_finding():
    out = udp.amplification_checks("127.0.0.1", [_udp_svc("dns", 59999)], timeout=0.5)
    assert out == []
