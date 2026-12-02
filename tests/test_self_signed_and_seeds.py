"""Two scan options decided on 2 Dec 2026.

* **Accept self-signed certificates** (per engagement, off by default): web targets whose
  certificate doesn't verify are scanned only when the engagement says so, and the untrusted
  certificate is then reported as a finding. Off, the run report says why nothing was scanned.
* **Crawl seeds** (``seed_urls`` / ``seed_forms`` in a web target's metadata): the crawl starts
  from URLs and forms a browser used, so endpoints no page links to are still tested.
"""
from __future__ import annotations

import datetime
import ipaddress
import logging
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from pentestiq.checks.base import HttpClient, RealHttpClient, Response
from pentestiq.checks.engine import build_context
from pentestiq.crawler import Crawler
from pentestiq.models import Asset, AssetType


class _Site(BaseHTTPRequestHandler):
    """Home page links to /about only; /hidden?item= and POST /feedback are unlinked."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, body: str, status=200):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send('<html><title>Home</title><a href="/about">About</a></html>')
        elif path == "/about":
            self._send("<html><title>About</title><p>about</p></html>")
        elif path == "/hidden":
            item = parse_qs(urlsplit(self.path).query).get("item", [""])[0]
            self._send(f'<html><title>Item</title><p>{item}</p><a href="/deeper">more</a></html>')
        elif path == "/deeper":
            self._send("<html><title>Deeper</title></html>")
        else:
            self._send("not found", 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        self._send("<html>thanks</html>")


def _serve(tls_dir: Path | None = None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    if tls_dir is not None:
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
        key, crt = tls_dir / "k.pem", tls_dir / "c.pem"
        key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.NoEncryption()))
        crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(crt), str(key))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    scheme = "https" if tls_dir is not None else "http"
    return srv, f"{scheme}://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture
def https_site(tmp_path):
    srv, url = _serve(tmp_path)
    yield url
    srv.shutdown()


@pytest.fixture
def http_site():
    srv, url = _serve()
    yield url
    srv.shutdown()


# ------------------------------------------------------------------ the HTTP clients

def test_clients_verify_by_default_and_accept_when_told(https_site):
    from pentestiq.validators.base import RealHttpClient as ValidatorClient
    strict = RealHttpClient(timeout=5).get(https_site + "/")
    assert strict.status == 0 and "CERTIFICATE_VERIFY_FAILED" in strict.text
    assert RealHttpClient(timeout=5, verify=False).get(https_site + "/").status == 200
    no_redirect = RealHttpClient(timeout=5, verify=False).raw_request("GET", https_site + "/",
                                                                      allow_redirects=False)
    assert no_redirect.status == 200
    assert ValidatorClient(timeout=5, verify=False).get(https_site + "/about").status == 200


def test_check_context_follows_the_target_setting():
    on = build_context(Asset(type=AssetType.WEB, identifier="https://x.test",
                             metadata={"accept_self_signed": True}))
    off = build_context(Asset(type=AssetType.WEB, identifier="https://x.test", metadata={"a": 1}))
    assert on.http.verify is False and off.http.verify is True


def test_engagement_option_reaches_web_targets_only():
    from pentestiq.engine import Engine
    eng = Engine().build_from_dict({"engagement": {"name": "t"}, "accept_self_signed": True,
                                    "scope": {"in_scope": ["https://app.test", "10.0.0.5"]}})
    by_id = {a.identifier: a.metadata for a in eng.assets}
    assert by_id["https://app.test"].get("accept_self_signed") is True
    assert "accept_self_signed" not in by_id["10.0.0.5"]
    off = Engine().build_from_dict({"engagement": {"name": "t"}, "scope": {"in_scope": ["https://app.test"]}})
    assert "accept_self_signed" not in off.assets[0].metadata


def test_api_requests_carry_the_option():
    from pentestiq.api.schemas import CreateEngagementRequest, CreateScheduleRequest
    assert CreateEngagementRequest(accept_self_signed=True).to_raw()["accept_self_signed"] is True
    assert CreateEngagementRequest().to_raw()["accept_self_signed"] is False
    assert CreateScheduleRequest(interval_seconds=3600,
                                 accept_self_signed=True).to_scope_raw()["accept_self_signed"] is True


def test_browser_crawl_follows_the_option():
    from pentestiq.crawler import SpaCrawler
    assert SpaCrawler().accept_self_signed is False
    assert SpaCrawler(accept_self_signed=True).accept_self_signed is True
    src = (Path(__import__("pentestiq.crawler.spa", fromlist=["x"]).__file__)).read_text(encoding="utf-8")
    assert "ignore_https_errors=self.accept_self_signed" in src


# ------------------------------------------------------------------ the web scan end to end

def _module_ctx(asset, notes):
    return SimpleNamespace(asset=asset, extra={}, rate_limiter=None, logger=logging.getLogger("t"),
                           control=None, note=notes.append)


def test_self_signed_site_is_skipped_with_a_reason_when_off(https_site):
    from pentestiq.modules.web import WebModule
    notes = []
    ctx = _module_ctx(Asset(type=AssetType.WEB, identifier=https_site + "/", metadata={"spa_crawl": False}),
                      notes)
    WebModule().discover(ctx)
    assert ctx.extra["crawl"].urls == []
    assert any("Accept self-signed certificates" in n for n in notes), notes


def test_self_signed_site_is_scanned_and_reported_when_on(https_site):
    from pentestiq.modules.web import WebModule
    notes = []
    asset = Asset(type=AssetType.WEB, identifier=https_site + "/",
                  metadata={"spa_crawl": False, "accept_self_signed": True})
    ctx = _module_ctx(asset, notes)
    mod = WebModule()
    mod.discover(ctx)
    assert len(ctx.extra["crawl"].urls) >= 2 and not notes
    found = mod._native_checks(ctx)
    cert = [f for f in found if f.title == "Untrusted TLS certificate"]
    assert len(cert) == 1 and cert[0].rule_id == "tls:untrusted-cert"
    assert "self-signed" in cert[0].evidence[0].description


def test_trusted_or_plain_http_site_gets_no_certificate_finding(http_site):
    from pentestiq.modules.web import _certificate_problem
    assert _certificate_problem(http_site + "/") is None


# ------------------------------------------------------------------ crawl seeds

def test_crawler_visits_unlinked_seed_urls_in_scope(http_site):
    res = Crawler(max_pages=20, max_depth=2).crawl(
        http_site + "/", extra_seeds=[http_site + "/hidden?item=7", "http://elsewhere.test/x",
                                      http_site + "/style.css"])
    assert http_site + "/hidden?item=7" in res.urls
    assert http_site + "/deeper" in res.urls                 # links on a seeded page are followed
    assert not any("elsewhere.test" in u for u in res.urls)
    assert res.params.get("/hidden") == ["item"]


def test_web_scan_starts_from_seed_urls_and_forms(http_site):
    from pentestiq.fuzzing import build_points
    from pentestiq.modules.web import WebModule
    asset = Asset(type=AssetType.WEB, identifier=http_site + "/", metadata={
        "spa_crawl": False,
        "seed_urls": [http_site + "/hidden?item=1"],
        "seed_forms": [{"action": http_site + "/feedback", "method": "POST", "inputs": ["email", "comment"]},
                       {"action": "http://elsewhere.test/f", "method": "POST", "inputs": ["x"]}]})
    ctx = _module_ctx(asset, [])
    WebModule().discover(ctx)
    crawl = ctx.extra["crawl"]
    assert http_site + "/hidden?item=1" in crawl.urls
    assert [(f.method, f.action, f.inputs) for f in crawl.forms] == \
        [("POST", http_site + "/feedback", ["email", "comment"])]
    meta = dict(asset.metadata, **crawl.to_check_metadata())
    cx = build_context(Asset(type=AssetType.WEB, identifier=asset.identifier, metadata=meta))
    points = {(p.method, p.location, p.param) for p in build_points(cx)}
    assert ("GET", "query", "item") in points
    assert {("POST", "body", "email"), ("POST", "body", "comment")} <= points


def test_console_offers_the_option():
    import pentestiq.api as api_pkg
    html = (Path(api_pkg.__file__).parent / "static" / "index.html").read_text(encoding="utf-8")
    assert 'id="t_selfsigned"' in html
    assert 'accept_self_signed:!!($("t_selfsigned")' in html
