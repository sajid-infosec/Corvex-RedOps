"""Attack-surface discovery: fixes from a live run for corvex-redops.com on 2 Dec 2026.

* The only certificate-log source answered 502 (and earlier took 21 s against an 8 s limit);
  its failure looked like "no subdomains", so www.corvex-redops.com was missed. A second
  certificate-transparency source is merged in, each source's status is kept, and the log
  searches get 60 s.
* A host answering only over HTTPS with a self-signed certificate was "not alive"; liveness
  no longer depends on trust, and the certificate problem is recorded on the host.
* Hosts are resolved and probed at the same time.
* The console named the third-party sources ("via seed, crtsh, subfinder").
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from pentestiq.checks.base import RealHttpClient, Response
import importlib

D = importlib.import_module("pentestiq.discovery.discover")   # the package exports a function of the same name
from pentestiq.discovery.sources import certspotter_subdomains, crtsh_subdomains


class Http:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, headers=None):
        self.calls.append(url)
        for k, v in self.routes.items():
            if k in url:
                r = v(url) if callable(v) else v
                return r
        return Response(status=0, headers={}, text="__error__: no route", elapsed_ms=1, url=url)


def _r(status, data):
    return Response(status=status, headers={}, text=data if isinstance(data, str) else json.dumps(data),
                    elapsed_ms=1, url="u")


def test_second_certificate_log_fills_in_when_the_first_fails():
    http = Http({"crt.sh": _r(502, "<html>Bad Gateway</html>"),
                 "certspotter": _r(200, [{"id": "1", "dns_names": ["corvex-redops.com", "www.corvex-redops.com",
                                                                  "*.dev.corvex-redops.com", "other.example"]}])})
    res = D.discover("corvex-redops.com", http_client=http, resolver=lambda h: ["15.135.80.234"], probe=False)
    assert [h.host for h in res.hosts] == ["corvex-redops.com", "dev.corvex-redops.com", "www.corvex-redops.com"]
    assert res.source_status == {"crtsh": "failed: HTTP 502", "certspotter": "ok"}
    assert res.stats["ct_sources_failed"] == ["crtsh"]
    assert res.sources_used == ["seed", "certspotter"]


def test_certificate_log_pages_and_rate_limit():
    page1 = [{"id": str(i), "dns_names": [f"h{i}.corvex-redops.com"]} for i in range(100)]
    page2 = [{"id": "200", "dns_names": ["last.corvex-redops.com"]}]
    http = Http({"after=99": _r(200, page2), "certspotter": _r(200, page1)})
    st = {}
    names = certspotter_subdomains("corvex-redops.com", http.get, st)
    assert len(names) == 101 and "last.corvex-redops.com" in names and st == {"certspotter": "ok"}
    st = {}
    assert certspotter_subdomains("corvex-redops.com", Http({"certspotter": _r(429, "")}).get, st) == set()
    assert st == {"certspotter": "failed: rate limit reached"}
    st = {}
    crtsh_subdomains("corvex-redops.com", Http({}).get, st)
    assert st["crtsh"].startswith("failed")


def test_log_searches_get_a_longer_time_limit(monkeypatch):
    seen = []
    monkeypatch.setattr(D, "crtsh_subdomains", lambda d, get, st: seen.append(get.__self__.timeout) or set())
    monkeypatch.setattr(D, "certspotter_subdomains", lambda d, get, st: seen.append(get.__self__.timeout) or set())
    D.discover("corvex-redops.com", http_client=RealHttpClient(timeout=8), resolver=lambda h: [], probe=False)
    assert seen == [60, 60]


def test_hosts_are_checked_at_the_same_time(monkeypatch):
    names = [{"id": "1", "dns_names": [f"h{i}.corvex-redops.com" for i in range(20)]}]
    http = Http({"crt.sh": _r(200, "[]"), "certspotter": _r(200, names)})

    def slow(h):
        time.sleep(0.5)
        return ["192.0.2.1"]
    t = time.monotonic()
    res = D.discover("corvex-redops.com", http_client=http, resolver=slow, probe=False)
    assert len(res.hosts) == 21 and time.monotonic() - t < 4      # was 21 x 0.5 s one after another


# ------------------------------------------------------------------ live check

class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        b = b"<html><title>Internal portal</title></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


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
                           critical=False).sign(k, hashes.SHA256()))
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_https_host_with_a_self_signed_certificate_is_alive(self_signed_https):
    from pentestiq.discovery.probe import probe_http
    p = probe_http(self_signed_https, D._default_http())
    assert p["alive"] and p["scheme"] == "https" and p["title"] == "Internal portal"
    assert p["tls_problem"] and "self" in p["tls_problem"]


def test_console_and_api_use_plain_labels_and_probe_without_trust():
    import pentestiq.api as api_pkg
    root = Path(api_pkg.__file__).parent
    html = (root / "static" / "index.html").read_text(encoding="utf-8")
    assert 'via ${(d.sources_used||[]).join(", ")}' not in html          # raw source ids
    assert 'crtsh:"certificate logs"' in html and "certificate-log search" in html
    assert "http_client=RealHttpClient(timeout=8, verify=False)" in (root / "app.py").read_text(encoding="utf-8")
