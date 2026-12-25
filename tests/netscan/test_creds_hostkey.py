"""P2-9c: the default-credential SSH probe no longer blindly trusts host keys.

It pins the server key on first contact (trust-on-first-use within the run) and
refuses a key that changes mid-run — a possible machine-in-the-middle — instead
of accepting every key via AutoAddPolicy.
"""
from __future__ import annotations

import pytest

from pentestiq.netscan import creds
from pentestiq.authscan.ssh import PinnedHostKeyPolicy


class _Svc:
    def __init__(self, name="ssh", port=22):
        self.name = name
        self.port = port


class _StubKey:
    def __init__(self, raw: bytes, name="ssh-ed25519"):
        self._raw, self._name = raw, name

    def asbytes(self):
        return self._raw

    def get_name(self):
        return self._name


def _fake_paramiko():
    captured = {}

    class SSHClient:
        def set_missing_host_key_policy(self, policy):
            captured["policy"] = policy        # one shared policy across attempts

        def connect(self, *a, **k):
            raise OSError("no real connection in test")

        def close(self):
            pass

    class AutoAddPolicy:                        # only used if the verifier import fails
        pass

    mod = type("paramiko", (), {"SSHClient": SSHClient, "AutoAddPolicy": AutoAddPolicy})
    return mod, captured


def test_ssh_probe_uses_verifying_policy_not_blind_accept():
    mod, captured = _fake_paramiko()
    out = creds.check(_Svc(), "127.0.0.1", timeout=0.1, paramiko=mod)
    assert out == []                                    # connect() raised → no hits
    assert isinstance(captured["policy"], PinnedHostKeyPolicy)   # verifying, not AutoAdd


def test_mid_run_host_key_change_is_refused():
    mod, captured = _fake_paramiko()
    creds.check(_Svc(), "10.0.0.9", timeout=0.1, paramiko=mod)
    policy = captured["policy"]
    # first sight of the host key: trust-on-first-use pins it
    policy.missing_host_key(None, "10.0.0.9", _StubKey(b"KEY-ORIGINAL"))
    # the same host presenting a different key mid-run → refused (raises)
    with pytest.raises(Exception):
        policy.missing_host_key(None, "10.0.0.9", _StubKey(b"KEY-SWAPPED"))


def test_ssh_probe_graceful_without_paramiko():
    assert creds.check(_Svc(), "127.0.0.1", timeout=0.1, paramiko=None) == []
