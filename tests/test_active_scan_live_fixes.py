"""Active scan fixes from the live run (headless browser -> capture -> active scan).

* A page that echoes the search term reported "NoSQL injection (error-based)" because the
  payload ``{$gt: ''}`` itself matched the ``$gt`` error sign. Error signs now ignore the
  echoed payload and anything already on the page before injection (NoSQL, XPath, LDAP, SQL).
* An HTTPS target whose certificate isn't trusted produced an empty scan with no reason;
  the run report now says why nothing was scanned.
"""
from __future__ import annotations

import datetime
import ipaddress
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from pentestiq.checks.base import RealHttpClient, Response
from pentestiq.fuzzing.detectors import (LdapInjectionDetector, NoSqliDetector, SqliErrorDetector,
                                         XpathInjectionDetector)
from pentestiq.modules.web import _unreachable_reason

POINT = SimpleNamespace(param="q")
BASE = Response(status=200, headers={}, text="<p>Results for juice</p>", elapsed_ms=1, url="http://t/s")


def _echo(template="<p>Results for {}</p>"):
    return lambda payload: Response(status=200, headers={}, text=template.format(payload), elapsed_ms=1,
                                    url="http://t/s")


@pytest.mark.parametrize("det", [NoSqliDetector(), XpathInjectionDetector(), LdapInjectionDetector(),
                                 SqliErrorDetector()])
def test_echoed_payload_is_not_an_error(det):
    assert det.probe(_echo(), POINT, BASE, None) is None


def test_html_escaped_echo_is_not_an_error():
    import html
    send = lambda p: Response(status=200, headers={}, text=f"<p>Results for {html.escape(p)}</p>",
                              elapsed_ms=1, url="http://t/s")
    assert NoSqliDetector().probe(send, POINT, BASE, None) is None


def test_real_nosql_error_is_still_found():
    send = lambda p: Response(status=500, headers={},
                              text="MongoServerError: unknown operator: $gt", elapsed_ms=1, url="http://t/s")
    hit = NoSqliDetector().probe(send, POINT, BASE, None)
    assert hit and hit["class"] == "NoSQL injection (error-based)"


def test_error_word_already_on_the_page_is_not_a_finding():
    docs = Response(status=200, headers={}, text="<p>Filter with $where or $gt</p>", elapsed_ms=1, url="u")
    send = lambda p: Response(status=200, headers={}, text="<p>Filter with $where or $gt</p>",
                              elapsed_ms=1, url="u")
    assert NoSqliDetector().probe(send, POINT, docs, None) is None


def test_real_sql_error_is_still_found():
    send = lambda p: Response(status=500, headers={}, text=f"SQLITE_ERROR: unrecognized token: \"{p}\"",
                              elapsed_ms=1, url="u")
    hit = SqliErrorDetector().probe(send, POINT, BASE, None)
    assert hit and hit["class"] == "SQL injection (error-based)"


# ------------------------------------------------------------------ unreachable targets

class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture
def self_signed_https(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(k, hashes.SHA256()))
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_untrusted_certificate_is_explained(self_signed_https):
    why = _unreachable_reason(RealHttpClient(timeout=5), self_signed_https)
    assert why and "certificate isn't trusted" in why and "no checks ran" in why


def test_refused_connection_is_explained():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    why = _unreachable_reason(RealHttpClient(timeout=5), f"http://127.0.0.1:{port}/")
    assert why and "refused" in why


def test_reachable_target_has_no_note():
    class Ok:
        def get(self, url, headers=None):
            return Response(status=200, headers={}, text="ok", elapsed_ms=1, url=url)
    assert _unreachable_reason(Ok(), "http://t/") is None


def test_web_module_puts_the_reason_in_the_run_report(self_signed_https):
    import logging
    from pentestiq.models import Asset, AssetType
    from pentestiq.modules.web import WebModule
    notes = []
    ctx = SimpleNamespace(asset=Asset(type=AssetType.WEB, identifier=self_signed_https,
                                      metadata={"spa_crawl": False}),
                          extra={}, rate_limiter=None, logger=logging.getLogger("t"),
                          control=None, note=notes.append)
    WebModule().discover(ctx)
    assert any("could not be scanned" in n and "certificate" in n for n in notes), notes
