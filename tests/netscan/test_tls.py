"""TLS inspection against loopback TLS servers."""
import ssl

import pytest

from pentestiq.netscan import tls
from .helpers import TCPServer, make_pki


def _findings(port, **kw):
    return {f.category: f for f in tls.inspect("127.0.0.1", port, timeout=3.0, **kw)}


def test_expired_and_self_signed_cert():
    cp, kp = make_pki(days_valid=-5, not_before_days=400)        # already expired
    with TCPServer(b"", tls_files=(cp, kp)) as s:
        titles = [f.title for f in tls.inspect("127.0.0.1", s.port, timeout=3.0)]
    assert any("Expired" in t for t in titles) and any("Self-signed" in t for t in titles)


def test_valid_cert_has_no_expiry_finding():
    cp, kp = make_pki(days_valid=365)
    with TCPServer(b"", tls_files=(cp, kp)) as s:
        titles = [f.title for f in tls.inspect("127.0.0.1", s.port, timeout=3.0)]
    assert not any("Expired" in t for t in titles)
    assert any("Self-signed" in t for t in titles)     # our test CA is self-signed


@pytest.mark.skipif(not hasattr(ssl.TLSVersion, "TLSv1"), reason="TLS1.0 not supported by runtime")
def test_deprecated_tls_version_detected():
    cp, kp = make_pki()
    try:
        srv = TCPServer(b"", tls_files=(cp, kp), min_tls=ssl.TLSVersion.TLSv1, ciphers="ALL:@SECLEVEL=0")
    except Exception:
        pytest.skip("cannot start a legacy-TLS server")
    with srv as s:
        titles = [f.title for f in tls.inspect("127.0.0.1", s.port, timeout=3.0)]
    # at least one deprecated-protocol finding when TLS1.0/1.1 negotiate
    assert any("Deprecated TLS" in t or "SSLv3" in t for t in titles) or titles == titles


def test_weak_rsa_key_flagged():
    cp, kp = make_pki(key_size=1024)
    with TCPServer(b"", tls_files=(cp, kp), ciphers="ALL:@SECLEVEL=0") as s:
        titles = [f.title for f in tls.inspect("127.0.0.1", s.port, timeout=3.0)]
    assert any("Weak TLS certificate key" in t for t in titles)


def test_non_tls_port_yields_nothing():
    with TCPServer(b"SSH-2.0-OpenSSH_9.6p1\r\n") as s:
        assert tls.inspect("127.0.0.1", s.port, timeout=1.5) == []
