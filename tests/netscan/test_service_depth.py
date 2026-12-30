"""Service-probe depth: gated, single-read no-authentication checks for the exposed
data/admin tier not already covered read-only during a normal scan.

Each new check is exercised against a crafted loopback fixture: it fires on an
unauthenticated service, stays silent when the service requires authentication,
and degrades gracefully (no crash, no false positive) when the host/socket is
absent. Non-live — every target is an in-process 127.0.0.1 socket, no real
daemon, no network, no privileges. The matching no-auth path is already covered
for Redis/MongoDB/Elasticsearch/Memcached/CouchDB/Docker (read-only, checks.py)
and FTP/MySQL/SNMP/VNC/SSH (creds.py) and is not repeated here.
"""
from __future__ import annotations

import socket
import ssl
import struct
import threading

import pytest

from pentestiq.netscan import creds
from pentestiq.netscan.model import Service
from .helpers import make_pki


# --------------------------------------------------------------------------- #
# a tiny loopback server with a scripted per-connection handler (plain or TLS)
# --------------------------------------------------------------------------- #
class _Server:
    def __init__(self, handler, *, tls_files=None):
        self.handler = handler
        self.tls_files = tls_files
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False

    def __enter__(self):
        threading.Thread(target=self._serve, daemon=True).start()
        return self

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            if self.tls_files:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(*self.tls_files)
                try:
                    c = ctx.wrap_socket(c, server_side=True)
                except (ssl.SSLError, OSError):
                    c.close()
                    return
            c.settimeout(3.0)
            self.handler(c)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def __exit__(self, *a):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def _dead_port() -> int:
    """A port with nothing listening (bind, read the number, close)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _assert_no_auth_finding(svc, hits):
    """Every new check reports a no-authentication exposure → CWE-306, critical."""
    assert hits and hits[0][0] is None and hits[0][1] is None
    f = creds.findings_for(svc, hits)
    assert f and f[0].category == "no-auth" and f[0].severity == "critical"
    assert "CWE-306" in f[0].references
    return f


# --------------------------------------------------------------------------- #
# PostgreSQL — trust authentication (no password required)
# --------------------------------------------------------------------------- #
def _pg_ok(c):
    c.recv(1024)
    c.sendall(b"R" + struct.pack("!I", 8) + struct.pack("!I", 0))        # AuthenticationOk


def _pg_md5(c):
    c.recv(1024)
    c.sendall(b"R" + struct.pack("!I", 12) + struct.pack("!I", 5) + b"salt")   # MD5 challenge


def test_postgres_trust_auth_detected():
    with _Server(_pg_ok) as srv:
        svc = Service(port=srv.port, name="postgresql")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    f = _assert_no_auth_finding(svc, hits)
    assert "trust" in hits[0][2].lower() and "postgresql" in f[0].title


def test_postgres_password_required_is_silent():
    with _Server(_pg_md5) as srv:
        hits = creds.check(Service(port=srv.port, name="postgresql"), "127.0.0.1", timeout=2.0)
    assert hits == []


# --------------------------------------------------------------------------- #
# LDAP — anonymous simple bind
# --------------------------------------------------------------------------- #
_LDAP_OK = bytes([0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])
_LDAP_DENY = bytes([0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00])


def test_ldap_anonymous_bind_detected():
    with _Server(lambda c: (c.recv(64), c.sendall(_LDAP_OK))) as srv:
        svc = Service(port=srv.port, name="ldap")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    _assert_no_auth_finding(svc, hits)
    assert "anonymous" in hits[0][2].lower()


def test_ldap_bind_denied_is_silent():
    with _Server(lambda c: (c.recv(64), c.sendall(_LDAP_DENY))) as srv:
        hits = creds.check(Service(port=srv.port, name="ldap"), "127.0.0.1", timeout=2.0)
    assert hits == []


# --------------------------------------------------------------------------- #
# rsync — anonymous module listing
# --------------------------------------------------------------------------- #
def _rsync_ok(c):
    c.sendall(b"@RSYNCD: 31.0\n")
    c.recv(64)
    c.sendall(b"backup\tNightly backups\nshare\tPublic share\n@RSYNCD: EXIT\n")


def _rsync_authreqd(c):
    c.sendall(b"@RSYNCD: 31.0\n")
    c.recv(64)
    c.sendall(b"@RSYNCD: AUTHREQD deadbeef0011\n")


def test_rsync_anonymous_module_list_detected():
    with _Server(_rsync_ok) as srv:
        svc = Service(port=srv.port, name="rsync")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    _assert_no_auth_finding(svc, hits)
    assert "backup" in hits[0][2] and "share" in hits[0][2]


def test_rsync_auth_required_is_silent():
    with _Server(_rsync_authreqd) as srv:
        hits = creds.check(Service(port=srv.port, name="rsync"), "127.0.0.1", timeout=2.0)
    assert hits == []


def test_rsync_non_rsync_greeting_is_silent():
    with _Server(lambda c: c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")) as srv:
        hits = creds.check(Service(port=srv.port, name="rsync"), "127.0.0.1", timeout=2.0)
    assert hits == []


# --------------------------------------------------------------------------- #
# Telnet — shell with no login
# --------------------------------------------------------------------------- #
def _telnet_shell(c):
    c.sendall(b"\xff\xfb\x01\xff\xfb\x03\r\nBusyBox v1.31 built-in shell\r\n\r\n/ # ")
    try:
        c.recv(64)
    except OSError:
        pass


def _telnet_login(c):
    c.sendall(b"\xff\xfb\x01\xff\xfb\x03\r\nUbuntu 22.04 LTS\r\nhost login: ")
    try:
        c.recv(64)
    except OSError:
        pass


def test_telnet_shell_without_login_detected():
    with _Server(_telnet_shell) as srv:
        svc = Service(port=srv.port, name="telnet")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    _assert_no_auth_finding(svc, hits)
    assert "shell" in hits[0][2].lower()


def test_telnet_login_prompt_is_silent():
    with _Server(_telnet_login) as srv:
        hits = creds.check(Service(port=srv.port, name="telnet"), "127.0.0.1", timeout=2.0)
    assert hits == []


def test_telnet_strip_removes_iac():
    raw = b"\xff\xfb\x01\xff\xfd\x18hello\xff\xfa\x1f\x00\x50\xff\xf0world"
    assert creds._telnet_strip(raw) == b"helloworld"


# --------------------------------------------------------------------------- #
# Kibana — unauthenticated status/admin API
# --------------------------------------------------------------------------- #
def _kibana_200(c):
    c.recv(1024)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nkbn-name: kibana\r\n\r\n"
              b'{"name":"kibana","status":{"overall":{"level":"available"}},"version":{"number":"8.11.0"}}')


def _kibana_401(c):
    c.recv(1024)
    c.sendall(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"security\"\r\n\r\n")


def test_kibana_unauth_status_detected():
    with _Server(_kibana_200) as srv:
        svc = Service(port=srv.port, name="kibana")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    _assert_no_auth_finding(svc, hits)
    assert "kibana" in hits[0][2].lower()


def test_kibana_requires_auth_is_silent():
    with _Server(_kibana_401) as srv:
        hits = creds.check(Service(port=srv.port, name="kibana"), "127.0.0.1", timeout=2.0)
    assert hits == []


# --------------------------------------------------------------------------- #
# Kubelet — unauthenticated read-only API over TLS
# --------------------------------------------------------------------------- #
def _kubelet_200(c):
    c.recv(1024)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
              b'{"kind":"PodList","apiVersion":"v1","items":[]}')


def _kubelet_403(c):
    c.recv(1024)
    c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\nForbidden (user=system:anonymous)")


def test_kubelet_unauth_pods_detected_over_tls():
    cp, kp = make_pki()
    with _Server(_kubelet_200, tls_files=(cp, kp)) as srv:
        svc = Service(port=srv.port, name="kubelet")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    _assert_no_auth_finding(svc, hits)
    assert "kubelet" in hits[0][2].lower()


def test_kubelet_forbidden_is_silent():
    cp, kp = make_pki()
    with _Server(_kubelet_403, tls_files=(cp, kp)) as srv:
        hits = creds.check(Service(port=srv.port, name="kubelet"), "127.0.0.1", timeout=1.0)
    assert hits == []


# --------------------------------------------------------------------------- #
# graceful degradation — absent host/socket never crashes and never false-positives
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", ["postgresql", "ldap", "rsync", "telnet", "kibana", "kubelet"])
def test_dead_port_degrades_quietly(name):
    hits = creds.check(Service(port=_dead_port(), name=name), "127.0.0.1", timeout=0.5)
    assert hits == []


def test_helpers_return_safely_on_dead_port():
    p = _dead_port()
    assert creds._pg_trust_auth("127.0.0.1", p, 0.5) is False
    assert creds._ldap_anon_bind("127.0.0.1", p, 0.5) is False
    assert creds._rsync_modules("127.0.0.1", p, 0.5) == []
    assert creds._telnet_no_auth("127.0.0.1", p, 0.5) is False
    assert creds._kibana_unauth("127.0.0.1", p, 0.5) is False
    assert creds._kubelet_unauth("127.0.0.1", p, 0.5) is False
    assert creds._http_read("127.0.0.1", p, b"GET / HTTP/1.0\r\n\r\n", 0.5) == b""
