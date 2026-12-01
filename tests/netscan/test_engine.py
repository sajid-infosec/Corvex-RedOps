"""Full-engine orchestration against a cluster of loopback services."""
import socket

from pentestiq.netscan import NetScanner, ScanOptions
from .helpers import TCPServer, make_pki


def _opt(ports, **kw):
    base = dict(tcp_ports=ports, scan_udp=False, allow_loopback=True, allow_raw=False,
                connect_timeout=1.0, banner_timeout=1.5, workers=16, host_workers=4)
    base.update(kw)
    return ScanOptions(**base)


def test_end_to_end_services_and_findings():
    servers = {
        "ssh": TCPServer(b"SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3\r\n"),
        "redis": TCPServer(respond_to={b"INFO": b"# Server\r\nredis_version:5.0.7\r\nos:Linux\r\n"},
                           wait_for_input=True),
        "telnet": TCPServer(b"\xff\xfd\x18\xff\xfd\x20"),
    }
    ctxs = {k: s.__enter__() for k, s in servers.items()}
    try:
        ports = [c.port for c in ctxs.values()]
        res = NetScanner(_opt(ports)).scan(["127.0.0.1"])
    finally:
        for s in servers.values():
            s.close()
    host = res.hosts[0]
    assert host.alive
    names = {s.name for s in host.services}
    assert {"ssh", "redis", "telnet"} <= names
    assert host.os_guess.startswith("Linux")
    titles = [f.title for f in host.findings]
    # unauthenticated redis (critical) and openssh CVEs present
    assert any("Unauthenticated Redis" in t for t in titles)
    assert any("OpenSSH 7.6p1" in t and "CVE" in t for t in titles)
    assert any("Telnet" in t for t in titles)
    assert res.summary()["by_severity"]["critical"] >= 1


def test_backport_aware_tentative_vs_firm():
    with TCPServer(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n") as s:
        res = NetScanner(_opt([s.port])).scan(["127.0.0.1"])
    findings = res.hosts[0].findings
    vuln = [f for f in findings if f.category.startswith("vulnerable-service")]
    assert any(f.tentative for f in vuln)              # backportable RCEs are tentative
    assert any(not f.tentative for f in vuln)          # Terrapin stays firm
    assert {f.category for f in vuln} == {"vulnerable-service", "vulnerable-service-tentative"}


def test_dead_host_returns_no_services(monkeypatch):
    # an address with nothing listening and discovery on
    opt = _opt([59990, 59991], ping_first=True)
    res = NetScanner(opt).scan(["127.0.0.1"])
    # loopback answers discovery (refused), but no services open on those ports
    assert res.hosts[0].open_ports() == []


def test_cidr_scans_multiple_hosts():
    # two listeners; scan a /31 covering 127.0.0.0-1 won't hit them, so assert the
    # expansion path yields one HostResult per address instead
    opt = _opt([22], ping_first=False, treat_all_alive=True)
    res = NetScanner(opt).scan(["127.0.0.0/30"])
    assert len(res.hosts) == 2            # .1 and .2 usable hosts


def test_treat_all_alive_skips_discovery():
    with TCPServer(b"SSH-2.0-OpenSSH_9.6p1\r\n") as s:
        opt = _opt([s.port], ping_first=False, treat_all_alive=True)
        res = NetScanner(opt).scan(["127.0.0.1"])
    assert res.hosts[0].reason == "discovery-skipped"
