"""Labelled loopback-API corpus for the API-security engine benchmark.

Builds, in-process and internet-free:
  * identity JWTs whose headers carry key-injection parameters (jwk / jku / x5u)
    and an injection `kid` — for the passive JWT detections (header-only decode).
  * a VULNERABLE loopback API and a SECURE twin, each serving:
      GET  /me      — token verification (vuln trusts a token-embedded jwk key and
                      alg:none; secure verifies only a pinned HMAC secret)
      POST /import   — a JSON body with a URL field (vuln fetches it server-side
                      → SSRF; secure only stores it)
  * a minimal OAST collaborator (loopback HTTP listener) implementing the
    new_token()/poll() interface BlindSsrfCheck expects.

Everything here is synthetic and generic — no real hosts, tokens or client data.
"""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from wsgiref.simple_server import make_server, WSGIRequestHandler


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(header: dict, payload: dict, sig: bytes = b"sig") -> str:
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{h}.{p}.{_b64(sig)}"


_NOW = int(time.time())
_PAYLOAD = {"sub": "user-1", "org": "org-1", "iat": _NOW, "exp": _NOW + 3600}

# identity tokens carrying key-injection headers (passive detection is header-only)
VULN_IDENTITIES = [
    {"name": "svc_jku", "token": make_jwt(
        {"alg": "RS256", "typ": "JWT", "kid": "k1",
         "jku": "https://attacker.example/jwks.json"}, _PAYLOAD)},
    {"name": "svc_x5u", "token": make_jwt(
        {"alg": "RS256", "typ": "JWT", "kid": "k2",
         "x5u": "https://attacker.example/cert.pem"}, _PAYLOAD)},
]
# metadata JWT: embedded self-signed jwk + a path-traversal kid
VULN_META_JWT = make_jwt(
    {"alg": "RS256", "typ": "JWT", "kid": "../../../../etc/passwd",
     "jwk": {"kty": "RSA", "e": "AQAB", "n": _b64(b"\x00" * 64), "kid": "x"}}, _PAYLOAD)

# clean controls — ordinary signed tokens, no key-injection, benign kid
CLEAN_IDENTITIES = [
    {"name": "user_a", "token": make_jwt({"alg": "HS256", "typ": "JWT", "kid": "prod-1"}, _PAYLOAD)},
    {"name": "user_b", "token": make_jwt({"alg": "HS256", "typ": "JWT", "kid": "prod-2"}, _PAYLOAD)},
]
CLEAN_META_JWT = make_jwt({"alg": "HS256", "typ": "JWT", "kid": "prod-1"}, _PAYLOAD)


# --------------------------------------------------------------- JWT verify (/me)
def _verify_embedded_jwk(token: str) -> bool:
    """VULN verifier: trust a key embedded in the token header (the jwk attack)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives import hashes
        parts = token.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
        if hdr.get("alg") == "none":
            return True                      # also accept unsigned (separate finding)
        jwk = hdr.get("jwk")
        if not jwk or jwk.get("kty") != "RSA":
            return False
        n = int.from_bytes(base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4)), "big")
        e = int.from_bytes(base64.urlsafe_b64decode(jwk["e"] + "=" * (-len(jwk["e"]) % 4)), "big")
        pub = rsa.RSAPublicNumbers(e, n).public_key()
        sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        pub.verify(sig, f"{parts[0]}.{parts[1]}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return True                          # signature valid against the token's OWN key
    except Exception:
        return False


class _QuietWSGI(WSGIRequestHandler):
    def log_message(self, *a):
        pass


def _make_app(vulnerable: bool):
    def app(environ, start):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD", "GET")
        if path == "/me":
            auth = environ.get("HTTP_AUTHORIZATION", "")
            tok = auth.split(None, 1)[1] if auth.lower().startswith("bearer ") else ""
            ok = _verify_embedded_jwk(tok) if vulnerable else False   # secure: pinned key only
            start("200 OK" if ok else "401 Unauthorized", [("Content-Type", "application/json")])
            return [b'{"ok":true}' if ok else b'{"error":"unauthorized"}']
        if path == "/import" and method in ("POST", "PUT"):
            try:
                n = int(environ.get("CONTENT_LENGTH") or 0)
                body = json.loads(environ["wsgi.input"].read(n) or b"{}")
            except Exception:
                body = {}
            if vulnerable:
                for v in body.values():       # fetch any URL-looking field server-side
                    if isinstance(v, str) and v.startswith(("http://", "https://")):
                        try:
                            urllib.request.urlopen(v, timeout=3).read(16)
                        except Exception:
                            pass
            start("200 OK", [("Content-Type", "application/json")])
            return [b'{"stored":true}']
        start("200 OK", [("Content-Type", "application/json")])
        return [b'{"service":"api"}']
    return app


def serve(vulnerable: bool):
    srv = make_server("127.0.0.1", 0, _make_app(vulnerable), handler_class=_QuietWSGI)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# --------------------------------------------------------------- OAST collaborator
class _Hit:
    def __init__(self, source_ip, method):
        self.source_ip = source_ip
        self.method = method
        self.kind = "http"


class OastStub:
    """In-process OAST collaborator implementing new_token()/poll()."""

    def __init__(self):
        self._hits = {}
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                tok = self.path.strip("/").split("/", 1)[0]
                outer._hits.setdefault(tok, []).append(_Hit(self.client_address[0], "GET"))
                self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        self.host, self.port = self._srv.server_address

    def new_token(self):
        import secrets
        tok = secrets.token_hex(10)
        return type("Handle", (), {"token": tok,
                                   "http_url": f"http://{self.host}:{self.port}/{tok}",
                                   "host": f"{self.host}:{self.port}"})()

    def poll(self, token):
        return self._hits.get(token, [])

    def shutdown(self):
        self._srv.shutdown()
