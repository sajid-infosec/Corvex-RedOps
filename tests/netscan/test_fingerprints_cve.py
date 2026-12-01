"""Service fingerprinting and backport-aware CVE matching (pure, no network)."""
import pytest

from pentestiq.netscan import fingerprints as F
from pentestiq.netscan import cve


@pytest.mark.parametrize("banner,name,product,version", [
    ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", "ssh", "OpenSSH", "8.9p1"),
    ("SSH-2.0-dropbear_2019.78\r\n", "ssh", "Dropbear SSH", "2019.78"),
    ("220 (vsFTPd 3.0.3)\r\n", "ftp", "vsftpd", "3.0.3"),
    ("220 ProFTPD 1.3.5 Server ready\r\n", "ftp", "ProFTPD", "1.3.5"),
    ("220 mail ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix", ""),
    ("220-mail Exim 4.90_1 ready\r\n", "smtp", "Exim", "4.90_1"),
    ("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n", "http", "nginx", "1.18.0"),
    ("HTTP/1.1 403\r\nServer: Apache/2.4.29 (Ubuntu)\r\n\r\n", "http", "Apache httpd", "2.4.29"),
    ("HTTP/1.1 200\r\nServer: Microsoft-IIS/10.0\r\n\r\n", "http", "Microsoft IIS", "10.0"),
    ("# Server\r\nredis_version:6.2.6\r\n", "redis", "Redis", "6.2.6"),
    ("VERSION 1.6.9\r\n", "memcached", "Memcached", "1.6.9"),
    ("RFB 003.008\n", "vnc", "VNC", "003.008"),
    ("+OK Dovecot ready.\r\n", "pop3", "Dovecot pop3d", ""),
])
def test_fingerprint(banner, name, product, version):
    fp = F.fingerprint(banner.encode())
    assert fp and fp["name"] == name and fp["product"] == product and fp["version"] == version


def test_unknown_banner_returns_none():
    assert F.fingerprint(b"\x00\x01\x02random garbage") is None
    assert F.fingerprint(b"") is None


def test_cpe_filled_with_version():
    fp = F.fingerprint(b"SSH-2.0-OpenSSH_7.6p1\r\n")
    assert fp["cpe"] == "cpe:/a:openbsd:openssh:7.6p1"


# ---------------- CVE matching ----------------
def test_firm_match_on_generic_build():
    out = cve.match("OpenSSH", "7.2", name="ssh", banner="SSH-2.0-OpenSSH_7.2")
    assert out and all(m["confidence"] == "firm" for m in out)
    assert any(m["cve"] == "CVE-2018-15473" for m in out)


def test_backport_aware_distro_build_is_tentative():
    banner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    out = cve.match("OpenSSH", "8.9p1", name="ssh", banner=banner)
    rce = [m for m in out if m["cve"] == "CVE-2024-6387"]
    assert rce and rce[0]["confidence"] == "tentative"


def test_protocol_cve_stays_firm_on_distro():
    out = cve.match("OpenSSH", "8.9p1", name="ssh", banner="... Ubuntu ...")
    terrapin = [m for m in out if m["cve"] == "CVE-2023-48795"]
    assert terrapin and terrapin[0]["confidence"] == "firm"


def test_backport_off_is_all_firm():
    out = cve.match("OpenSSH", "8.9p1", name="ssh", banner="Ubuntu", backport_aware=False)
    assert out and all(m["confidence"] == "firm" for m in out)


def test_patched_version_has_no_cve():
    assert cve.match("OpenSSL", "1.0.1g", banner="") == [
        m for m in cve.match("OpenSSL", "1.0.1g", banner="") if m["cve"] != "CVE-2014-0160"]
    assert not any(m["cve"] == "CVE-2014-0160" for m in cve.match("OpenSSL", "1.0.1g", banner=""))


def test_heartbleed_firm_without_distro_tag():
    out = cve.match("OpenSSL", "1.0.1", banner="")
    hb = [m for m in out if m["cve"] == "CVE-2014-0160"]
    assert hb and hb[0]["confidence"] == "firm" and hb[0]["kev"]


def test_vsftpd_backdoor_exact_version():
    assert any(m["cve"] == "CVE-2011-2523" for m in cve.match("vsftpd", "2.3.4", name="ftp", banner="220 vsFTPd 2.3.4"))
    assert not cve.match("vsftpd", "3.0.3", name="ftp", banner="220 vsFTPd 3.0.3")


def test_redis_packaging_cve_firm_on_distro():
    out = cve.match("Redis", "5.0.7", name="redis", banner="redis on debian")
    lua = [m for m in out if m["cve"] == "CVE-2022-0543"]
    assert lua and lua[0]["confidence"] == "firm"      # packaging bug, not backport-masked


def test_sorting_firm_and_severity_first():
    out = cve.match("Apache httpd", "2.4.0", name="http", banner="")
    assert out[0]["confidence"] == "firm"
    # criticals before mediums within firm
    sevs = [m["severity"] for m in out if m["confidence"] == "firm"]
    assert sevs == sorted(sevs, key=lambda s: {"critical": 0, "high": 1, "medium": 2, "low": 3}[s])
