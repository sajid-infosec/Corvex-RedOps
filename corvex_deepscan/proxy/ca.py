"""Interception CA: create, load, export, and mint per-host leaf certificates.

To decrypt TLS the operator installs this CA in the trust store of the browser
or device they are *authorized* to test — the same trust step any intercepting
proxy requires, and the deliberate, operator-controlled gate on interception.

Files in the config dir (default ``~/.corvex-deepscan``):

* ``corvex-ca.pem``      CA certificate (safe to share / install)
* ``corvex-ca.cer``      the same certificate, DER (Windows / Android import)
* ``corvex-ca-key.pem``  CA private key, mode 0600 — never exported

A config dir that already holds a CA from the previous capture backend
(``mitmproxy-ca.pem``, key + certificate) is reused, so devices that trust it
keep working after the upgrade.

Each install gets its own CA (random serial and name suffix). Leaf certificates
are minted on demand, valid for 397 days (the browser maximum), with the host
in subjectAltName and serverAuth EKU. One RSA-2048 leaf key is shared by all
leaves in a process (signing is cheap; key generation is not).
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import secrets
import shutil
import stat
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path

DEFAULT_CONFDIR = Path(os.environ.get("CORVEX_DEEPSCAN_CONFDIR") or (Path.home() / ".corvex-deepscan"))
CA_CERT = "corvex-ca.pem"
CA_DER = "corvex-ca.cer"
CA_KEY = "corvex-ca-key.pem"
LEGACY_COMBINED = "mitmproxy-ca.pem"                  # key + cert (previous backend)
CA_FILENAMES = (CA_CERT, "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer",
                "mitmproxy-ca-cert.p12", LEGACY_COMBINED)
CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 397


def ca_dir(confdir: str | None = None) -> Path:
    """The CA directory: explicit ``confdir``, else ``CORVEX_DEEPSCAN_CONFDIR``
    (read at call time), else ``~/.corvex-deepscan``."""
    if confdir:
        return Path(confdir)
    env = os.environ.get("CORVEX_DEEPSCAN_CONFDIR")
    return Path(env) if env else Path.home() / ".corvex-deepscan"


def find_ca(confdir: str | None = None) -> Path | None:
    d = ca_dir(confdir)
    for name in CA_FILENAMES:
        p = d / name
        if p.exists():
            return p
    return None


def _crypto():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:  # pragma: no cover - cryptography is a Corvex core dep
        raise RuntimeError("the capture proxy needs the 'cryptography' package "
                           "(pip install cryptography)") from exc
    return x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID


def available() -> bool:
    try:
        _crypto()
        return True
    except RuntimeError:
        return False


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class CertificateAuthority:
    """Loads or creates the CA and mints cached leaf certificates."""

    def __init__(self, confdir: str | None = None, cache_size: int = 1024):
        self.dir = ca_dir(confdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self._lock = threading.Lock()
        self._cache: "OrderedDict[str, tuple[str, str]]" = OrderedDict()
        self._cache_size = cache_size
        self._tmp = Path(tempfile.mkdtemp(prefix="corvex-leaf-"))
        self.cert, self.key = self._load_or_create()
        self._leaf_key = None
        self._leaf_key_path: Path | None = None

    # -- CA ------------------------------------------------------------------
    @property
    def cert_path(self) -> Path:
        p = self.dir / CA_CERT
        return p if p.exists() else self.dir / LEGACY_COMBINED

    def _load_or_create(self):
        x509, hashes, serialization, rsa, _eku, NameOID = _crypto()
        cpath, kpath = self.dir / CA_CERT, self.dir / CA_KEY
        if cpath.exists() and kpath.exists():
            cert = x509.load_pem_x509_certificate(cpath.read_bytes())
            key = serialization.load_pem_private_key(kpath.read_bytes(), password=None)
            return cert, key
        legacy = self.dir / LEGACY_COMBINED
        if legacy.exists():
            data = legacy.read_bytes()
            try:
                key = serialization.load_pem_private_key(data, password=None)
                cert = x509.load_pem_x509_certificate(data)
                return cert, key
            except ValueError:
                pass
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        suffix = secrets.token_hex(3).upper()
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"Corvex-RedOps Deep Scan CA {suffix}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Corvex-RedOps"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Deep Scan capture proxy"),
        ])
        now = _now()
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(days=2))
                .not_valid_after(now + _dt.timedelta(days=CA_VALIDITY_DAYS))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True,
                                             crl_sign=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, encipher_only=False,
                                             decipher_only=False), critical=True)
                .add_extension(ski, critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
                               critical=False)
                .sign(key, hashes.SHA256()))
        _write_private(kpath, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        cpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (self.dir / CA_DER).write_bytes(cert.public_bytes(serialization.Encoding.DER))
        return cert, key

    def ca_pem(self) -> bytes:
        _x, _h, serialization, *_ = _crypto()
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def fingerprint_sha256(self) -> str:
        _x, hashes, *_ = _crypto()
        return self.cert.fingerprint(hashes.SHA256()).hex(":").upper()

    # -- leaves --------------------------------------------------------------
    def _ensure_leaf_key(self):
        if self._leaf_key is None:
            _x, _h, serialization, rsa, *_ = _crypto()
            self._leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            self._leaf_key_path = self._tmp / "leaf-key.pem"
            _write_private(self._leaf_key_path, self._leaf_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
        return self._leaf_key

    def leaf_files(self, host: str) -> tuple[str, str]:
        """(cert_path, key_path) for ``host``; minted and cached on first use."""
        host = (host or "").strip().lower().rstrip(".") or "localhost"
        with self._lock:
            hit = self._cache.get(host)
            if hit:
                self._cache.move_to_end(host)
                return hit
            x509, hashes, serialization, _rsa, EKU, NameOID = _crypto()
            key = self._ensure_leaf_key()
            try:
                ip = ipaddress.ip_address(host.strip("[]"))
                san = [x509.IPAddress(ip)]
                cn = str(ip)
            except ValueError:
                san = [x509.DNSName(host)]
                cn = host if len(host) <= 64 else host[:64]
            now = _now()
            ca_ski = self.cert.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier).value if self._has_ski() else None
            b = (x509.CertificateBuilder()
                 .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                 .issuer_name(self.cert.subject)
                 .public_key(key.public_key())
                 .serial_number(x509.random_serial_number())
                 .not_valid_before(now - _dt.timedelta(days=1))
                 .not_valid_after(now + _dt.timedelta(days=LEAF_VALIDITY_DAYS))
                 .add_extension(x509.SubjectAlternativeName(san), critical=False)
                 .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                 .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True,
                                              content_commitment=False, data_encipherment=False,
                                              key_agreement=False, key_cert_sign=False,
                                              crl_sign=False, encipher_only=False,
                                              decipher_only=False), critical=True)
                 .add_extension(x509.ExtendedKeyUsage([EKU.SERVER_AUTH]), critical=False))
            # Always carry an Authority Key Identifier (strict validators require it); a
            # legacy CA without an SKI gets one derived from its public key.
            aki = (x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski) if ca_ski is not None
                   else x509.AuthorityKeyIdentifier.from_issuer_public_key(self.cert.public_key()))
            b = b.add_extension(aki, critical=False)
            cert = b.sign(self.key, hashes.SHA256())
            fname = self._tmp / f"leaf-{secrets.token_hex(8)}.pem"
            fname.write_bytes(cert.public_bytes(serialization.Encoding.PEM)
                              + self.ca_pem())
            entry = (str(fname), str(self._leaf_key_path))
            self._cache[host] = entry
            while len(self._cache) > self._cache_size:
                _old, (cp, _kp) = self._cache.popitem(last=False)
                try:
                    os.unlink(cp)
                except OSError:
                    pass
            return entry

    def _has_ski(self) -> bool:
        x509 = _crypto()[0]
        try:
            self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            return True
        except x509.ExtensionNotFound:
            return False

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)


def ensure_ca(confdir: str | None = None) -> Path:
    """Create the CA if missing; return the certificate path."""
    ca = CertificateAuthority(confdir)
    try:
        return ca.cert_path
    finally:
        ca.cleanup()


def export_ca(dest: str, confdir: str | None = None, der: bool = False, create: bool = False) -> Path:
    """Write the CA *certificate* (never the key) to ``dest`` for installation in
    a trust store. Raises FileNotFoundError when no CA exists yet, unless
    ``create`` is set (then one is generated first)."""
    src = find_ca(confdir)
    if src is None:
        if not create:
            raise FileNotFoundError(
                f"CA not found in {ca_dir(confdir)}. Start the capture proxy once to generate it.")
        ensure_ca(confdir)
        src = find_ca(confdir)
    out = Path(dest)
    out.parent.mkdir(parents=True, exist_ok=True)
    if src.name in (CA_CERT, LEGACY_COMBINED):
        # these files are parsed so that only the certificate is written — the
        # combined legacy file also holds the private key.
        x509, _h, serialization, *_ = _crypto()
        cert = x509.load_pem_x509_certificate(src.read_bytes())
        enc = serialization.Encoding.DER if der else serialization.Encoding.PEM
        out.write_bytes(cert.public_bytes(enc))
        return out
    # legacy certificate-only files are copied as they are (PEM preferred)
    pem = src.with_suffix(".pem") if src.suffix != ".pem" else src
    shutil.copyfile(pem if pem.exists() else src, out)
    return out
