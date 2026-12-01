"""H-1: a scope entry authorizes as much as it names.

A bare host, domain, wildcard or CIDR covers every port and scheme on it; a
"host:port" entry covers that port; a URL entry covers its scheme and port (the
scheme's default port when none is written). Exclusions stay whole-host.
"""
from __future__ import annotations

import pytest

from pentestiq.models import Scope


@pytest.mark.parametrize("target, ok", [
    ("https://app.test/login", True),
    ("https://app.test:443/x", True),
    ("wss://app.test/socket", True),          # wss runs on the https service
    ("https://app.test:8443/admin", False),    # another service on the host
    ("http://app.test/", False),               # another scheme (and port 80)
    ("app.test:22", False),
    ("https://api.app.test/v1", True),         # subdomains keep the same rule
    ("https://api.app.test:8443/v1", False),
    ("app.test", True),                        # host-level check: nothing more to compare
])
def test_url_entry_covers_its_scheme_and_port(target, ok):
    assert Scope(in_scope=["https://app.test"]).is_in_scope(target) is ok


def test_url_entry_with_explicit_port():
    s = Scope(in_scope=["http://localhost:3000"])
    assert s.is_in_scope("http://localhost:3000/rest/products") is True
    assert s.is_in_scope("http://localhost:3001/") is False
    assert s.is_in_scope("https://localhost:3000/") is False


def test_default_port_written_or_not_is_the_same():
    s = Scope(in_scope=["http://app.test:80"])
    assert s.is_in_scope("http://app.test/") is True
    assert Scope(in_scope=["http://app.test"]).is_in_scope("http://app.test:80/") is True


def test_host_port_entry_covers_that_port_on_any_scheme():
    s = Scope(in_scope=["app.test:8443"])
    assert s.is_in_scope("https://app.test:8443/") is True
    assert s.is_in_scope("http://app.test:8443/") is True
    assert s.is_in_scope("https://app.test/") is False


@pytest.mark.parametrize("entry", ["app.test", "*.app.test"])
def test_bare_host_covers_every_port(entry):
    s = Scope(in_scope=[entry])
    for t in ("https://app.test:8443/", "http://app.test/", "app.test:22", "app.test"):
        assert s.is_in_scope(t) is True, t


def test_cidr_covers_every_port():
    s = Scope(in_scope=["10.0.0.0/24"])
    assert s.is_in_scope("10.0.0.5:3389") is True
    assert s.is_in_scope("https://10.0.0.5:8443/") is True
    assert s.is_in_scope("10.0.1.5:3389") is False


def test_ipv6_with_port():
    s = Scope(in_scope=["http://[::1]:8080"])
    assert s.is_in_scope("http://[::1]:8080/x") is True
    assert s.is_in_scope("http://[::1]:9090/x") is False
    assert s.is_in_scope("[::1]:8080") is True
    assert Scope(in_scope=["::1"]).is_in_scope("http://[::1]:9090/") is True


def test_exclusions_stay_whole_host():
    # an exclusion naming one port still excludes the whole host: it can never let more through
    s = Scope(in_scope=["app.test"], exclusions=["https://app.test:8443"])
    assert s.is_in_scope("https://app.test/") is False
    assert s.is_in_scope("app.test:22") is False
