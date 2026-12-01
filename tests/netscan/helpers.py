"""Shared test helpers: in-process TCP/UDP listeners and a self-signed PKI.

Every network test target is a loopback socket server with a canned response, so
tests are deterministic and need no privileges, no real daemons and no network.
"""
from __future__ import annotations

import datetime
import socket
import ssl
import tempfile
import threading
from pathlib import Path


class TCPServer:
    """A loopback TCP server. `handler(data)->bytes` or a fixed banner."""

    def __init__(self, banner: bytes = b"", *, respond_to=None, wait_for_input: bool = False,
                 tls_files=None, min_tls=None, ciphers=None):
        self.banner = banner
        self.respond_to = respond_to            # dict{prefix: reply} or callable(data)->bytes
        self.wait = wait_for_input
        self.tls_files = tls_files
        self.min_tls = min_tls
        self.ciphers = ciphers
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.close()

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _ctx(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.ciphers:
            try:
                ctx.set_ciphers(self.ciphers)      # lower SECLEVEL before loading a weak cert
            except ssl.SSLError:
                pass
        ctx.load_cert_chain(self.tls_files[0], self.tls_files[1])
        if self.min_tls is not None:
            try:
                ctx.minimum_version = self.min_tls
            except (ValueError, OSError):
                pass
        if self.ciphers:
            try:
                ctx.set_ciphers(self.ciphers)
            except ssl.SSLError:
                pass
        return ctx

    def _serve(self):
        ctx = self._ctx() if self.tls_files else None
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, ctx), daemon=True).start()

    def _handle(self, conn, ctx):
        try:
            if ctx is not None:
                try:
                    conn = ctx.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError):
                    conn.close()
                    return
            conn.settimeout(3.0)
            if self.banner and not self.wait:
                conn.sendall(self.banner)
            if self.respond_to is not None or self.wait:
                # keep answering each request until the client goes away (models
                # line protocols like FTP's USER/PASS dialogue)
                for _ in range(8):
                    try:
                        data = conn.recv(4096)
                    except (socket.timeout, OSError):
                        break
                    if not data:
                        break
                    reply = self._reply(data)
                    if reply:
                        conn.sendall(reply)
                    if not isinstance(self.respond_to, dict) and not callable(self.respond_to):
                        break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _reply(self, data: bytes) -> bytes:
        if callable(self.respond_to):
            return self.respond_to(data) or b""
        if isinstance(self.respond_to, dict):
            for prefix, reply in self.respond_to.items():
                if data.startswith(prefix) or prefix in data:
                    return reply
        return self.banner


class UDPServer:
    def __init__(self, responder):
        self.responder = responder               # callable(data)->bytes|None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                break
            reply = self.responder(data)
            if reply is not None:
                try:
                    self.sock.sendto(reply, addr)
                except OSError:
                    pass


def make_pki(cn="test.local", *, key_size=2048, days_valid=365, not_before_days=1):
    """Return (cert_path, key_path) for a self-signed cert."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=not_before_days))
            .not_valid_after(now + datetime.timedelta(days=days_valid))
            .sign(key, hashes.SHA256()))
    d = Path(tempfile.mkdtemp())
    cp, kp = d / "cert.pem", d / "key.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()))
    return str(cp), str(kp)
