"""Target expansion — the CIDR / range / resolve logic and its safety rails."""
import socket

from pentestiq.netscan import targets


def _r(ip):
    return lambda h, v6: [(ip, socket.AF_INET)]


def test_cidr_expands_every_host_not_just_the_first():
    r = targets.expand(["192.168.10.0/29"])
    ips = [t.ip for t in r.targets]
    # /29 => .1..6 usable hosts
    assert ips == [f"192.168.10.{i}" for i in range(1, 7)]


def test_slash31_and_slash32_included():
    assert [t.ip for t in targets.expand(["10.0.0.4/31"]).targets] == ["10.0.0.4", "10.0.0.5"]
    assert [t.ip for t in targets.expand(["10.0.0.9/32"]).targets] == ["10.0.0.9"]


def test_ranges_long_and_short_form():
    assert [t.ip for t in targets.expand(["10.0.0.1-10.0.0.3"]).targets] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert [t.ip for t in targets.expand(["10.0.0.8-10"]).targets] == ["10.0.0.8", "10.0.0.9", "10.0.0.10"]


def test_url_entry_keeps_host_and_hinted_port():
    r = targets.expand(["https://web.example:8443/app"], resolver=_r("203.0.113.5"))
    assert len(r.targets) == 1
    t = r.targets[0]
    assert t.ip == "203.0.113.5" and t.host == "web.example" and 8443 in t.hinted_ports


def test_hostname_resolution_and_nxdomain():
    assert [t.ip for t in targets.expand(["host.test"], resolver=_r("198.51.100.9")).targets] == ["198.51.100.9"]
    r = targets.expand(["nope.invalid"], resolver=lambda h, v6: [])
    assert r.targets == [] and r.skipped and "resolve" in r.skipped[0][1]


def test_max_hosts_caps_a_huge_cidr():
    r = targets.expand(["10.0.0.0/8"], max_hosts=50)
    assert len(r.targets) == 50 and r.truncated


def test_loopback_and_private_rails():
    assert targets.expand(["127.0.0.1"]).skipped                      # loopback refused by default
    assert targets.expand(["127.0.0.1"], allow_loopback=True).targets
    r = targets.expand(["10.1.2.3"], allow_private=False)
    assert r.skipped and not r.targets
    assert targets.expand(["10.1.2.3"], allow_private=True).targets    # default allows RFC1918


def test_dedup_merges_hinted_ports():
    r = targets.expand(["203.0.113.7", "https://203.0.113.7:9443"], allow_private=True)
    assert len(r.targets) == 1 and 9443 in r.targets[0].hinted_ports


def test_cidr_not_confused_with_url_path():
    # host/path must NOT be parsed as a network
    r = targets.expand(["http://api.test/v1/users"], resolver=_r("203.0.113.1"))
    assert len(r.targets) == 1 and r.targets[0].host == "api.test"
