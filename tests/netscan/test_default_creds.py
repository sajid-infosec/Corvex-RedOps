"""P2-6d: FTP + MySQL default-credential checks (previously dead code — listed in
DEFAULTS but never implemented in check()), plus the new safe SNMP default-community
and VNC no-authentication probes. Redis/SSH stay covered by test_raw_creds_probe.py.

Network-touching protocol logic (SNMP/VNC) is tested against short-lived mock
servers on 127.0.0.1; FTP/MySQL dispatch is tested by injecting the login helper
(a real FTP/MySQL server is out of scope for a unit test)."""
from __future__ import annotations

import socket
import threading

import pytest

from pentestiq.netscan import creds
from pentestiq.netscan.model import Service


# --------------------------------------------------------------------------- #
# mock servers
# --------------------------------------------------------------------------- #
class _TCPOnce:
    """A one-shot TCP server; `handler(conn)` runs for the single connection."""
    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]

    def __enter__(self):
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()
        return self

    def _serve(self):
        try:
            c, _ = self.sock.accept()
            self.handler(c)
            c.close()
        except OSError:
            pass

    def __exit__(self, *a):
        try:
            self.sock.close()
        except OSError:
            pass


class _UDPOnce:
    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def __enter__(self):
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()
        return self

    def _serve(self):
        try:
            data, addr = self.sock.recvfrom(4096)
            self.handler(self.sock, data, addr)
        except OSError:
            pass

    def __exit__(self, *a):
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# FTP (dispatch via injected helper)
# --------------------------------------------------------------------------- #
def test_ftp_anonymous_detected(monkeypatch):
    monkeypatch.setattr(creds, "_try_ftp", lambda ip, port, u, pw, t: u == "anonymous")
    svc = Service(port=21, name="ftp")
    hits = creds.check(svc, "127.0.0.1", timeout=1.0)
    assert len(hits) == 1 and hits[0][0] == "anonymous"
    assert "anonymous" in hits[0][2].lower()
    f = creds.findings_for(svc, hits)
    assert f[0].category == "default-creds" and f[0].severity == "critical"


def test_ftp_no_hit(monkeypatch):
    monkeypatch.setattr(creds, "_try_ftp", lambda *a: False)
    assert creds.check(Service(port=21, name="ftp"), "127.0.0.1", timeout=1.0) == []


# --------------------------------------------------------------------------- #
# MySQL (dispatch via injected helper)
# --------------------------------------------------------------------------- #
def test_mysql_empty_password_detected(monkeypatch):
    monkeypatch.setattr(creds, "_try_mysql",
                        lambda ip, port, u, pw, t, pymysql=None: u == "root" and pw == "")
    svc = Service(port=3306, name="mysql")
    hits = creds.check(svc, "127.0.0.1", timeout=1.0)
    assert hits and hits[0][0] == "root" and hits[0][1] == ""
    assert "empty password" in hits[0][2]
    f = creds.findings_for(svc, hits)
    assert "root" in f[0].title and f[0].category == "default-creds"


def test_mysql_no_driver_returns_empty(monkeypatch):
    monkeypatch.setattr(creds, "_try_mysql", lambda *a, **k: None)
    assert creds.check(Service(port=3306, name="mysql"), "127.0.0.1", timeout=1.0) == []


# --------------------------------------------------------------------------- #
# SNMP default community (real packet against a mock agent)
# --------------------------------------------------------------------------- #
def test_snmp_default_community_detected():
    def agent(sock, data, addr):
        # accept only if our community is present and it's a GET (0xA0); reply a GET-RESPONSE
        if b"public" in data and 0xA0 in data:
            sock.sendto(bytes([0x30, 0x04, 0xA2, 0x02, 0x00, 0x00]), addr)
    with _UDPOnce(agent) as srv:
        svc = Service(port=srv.port, name="snmp")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    assert hits and hits[0][1] == "public"
    assert "community" in hits[0][2].lower()
    assert creds.findings_for(svc, hits)[0].category == "default-creds"


def test_snmp_wrong_community_no_reply_no_hit():
    def silent(sock, data, addr):
        pass                                     # agent drops unknown communities
    with _UDPOnce(silent) as srv:
        hits = creds.check(Service(port=srv.port, name="snmp"), "127.0.0.1", timeout=0.6)
    assert hits == []


def test_snmp_request_is_wellformed():
    # the encoded GET must be a SEQUENCE carrying a GetRequest PDU (0xA0) and the community
    captured = {}

    def agent(sock, data, addr):
        captured["pkt"] = data
    with _UDPOnce(agent) as srv:
        creds._snmp_get_sysdescr("127.0.0.1", srv.port, "public", 0.6)
    pkt = captured["pkt"]
    assert pkt[0] == 0x30 and 0xA0 in pkt and b"public" in pkt
    assert bytes([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]) in pkt  # sysDescr.0 OID


# --------------------------------------------------------------------------- #
# VNC no-authentication
# --------------------------------------------------------------------------- #
def _vnc_handler(types, minor=b"008"):
    def handler(c):
        c.sendall(b"RFB 003." + minor + b"\n")
        c.recv(12)
        c.sendall(bytes([len(types)]) + bytes(types))
    return handler


def test_vnc_no_auth_detected():
    with _TCPOnce(_vnc_handler([1, 2])) as srv:      # offers None(1) + VncAuth(2)
        svc = Service(port=srv.port, name="vnc")
        hits = creds.check(svc, "127.0.0.1", timeout=2.0)
    assert hits and hits[0][0] is None and hits[0][1] is None
    f = creds.findings_for(svc, hits)
    assert f[0].category == "no-auth" and f[0].severity == "critical"
    assert "CWE-306" in f[0].references


def test_vnc_auth_required_no_hit():
    with _TCPOnce(_vnc_handler([2])) as srv:         # only VncAuth(2) offered
        hits = creds.check(Service(port=srv.port, name="vnc"), "127.0.0.1", timeout=2.0)
    assert hits == []


def test_vnc_rfb33_single_type():
    def handler(c):
        c.sendall(b"RFB 003.003\n")
        c.recv(12)
        c.sendall((1).to_bytes(4, "big"))            # RFB 3.3: server dictates type None
    with _TCPOnce(handler) as srv:
        assert creds._vnc_no_auth("127.0.0.1", srv.port, 2.0) is True


# --------------------------------------------------------------------------- #
# an unknown service never produces a hit
# --------------------------------------------------------------------------- #
def test_unknown_service_no_hit():
    assert creds.check(Service(port=9999, name="whatever"), "127.0.0.1", timeout=0.5) == []
