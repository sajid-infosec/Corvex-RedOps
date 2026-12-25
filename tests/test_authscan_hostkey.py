"""P2-9b Authscan hardening — SSH host-key verification + backport-aware CVEs.

Two capabilities, both validated offline (no live host, no network):

  1. SSH host-key verification that replaces the old blind auto-accept with a
     pure, socket-independent policy: a matching pin proceeds, a changed key is
     refused and flagged (possible MITM), and trust-on-first-use is an explicit
     opt-in that records+pins the key.
  2. Backport-aware OS-package CVE matching: an offline distro-patched-version
     seed suppresses a CVE whose fix is backported into the installed distro
     revision, while an older revision is still flagged.

The paramiko adapter is exercised with a stub key object (no socket); the pure
policy and the backport logic need no paramiko at all.
"""
import pytest

from pentestiq.models import Asset, AssetType, Severity, Confidence
from pentestiq.vault import Credential
from pentestiq.authscan import (
    run_authenticated_scan, match_pkg_cves,
    SSHHostKeyPolicy, PinnedHostKeyPolicy, HostKeyVerdict,
    host_key_fingerprint, host_key_mismatch_finding,
)
from pentestiq.authscan import runner as runner_mod
from pentestiq.authscan.packages import _deb_verrevcmp, _distro_of


def _asset():
    return Asset(type=AssetType.INFRA, identifier="10.0.0.5")


# --------------------------------------------------------------------------- #
# Stub server key — the only shape the policy/adapter needs (no live socket).  #
# --------------------------------------------------------------------------- #
class _StubKey:
    def __init__(self, blob: bytes, name: str = "ssh-ed25519"):
        self._blob, self._name = blob, name

    def asbytes(self) -> bytes:
        return self._blob

    def get_name(self) -> str:
        return self._name


KEY_A = b"server-key-blob-AAAA"
KEY_B = b"server-key-blob-BBBB-different"


# --------------------------------------------------------------------------- #
# 1a. Fingerprinting — pure, deterministic, OpenSSH-shaped                     #
# --------------------------------------------------------------------------- #
def test_fingerprint_formats_and_determinism():
    import base64, hashlib
    fp = host_key_fingerprint(KEY_A)
    assert fp.startswith("SHA256:") and "=" not in fp          # no base64 padding
    expect = "SHA256:" + base64.b64encode(hashlib.sha256(KEY_A).digest()).decode().rstrip("=")
    assert fp == expect and host_key_fingerprint(KEY_A) == fp  # deterministic
    md5 = host_key_fingerprint(KEY_A, "md5")
    assert md5.startswith("MD5:") and len(md5.split(":")) == 17  # MD5: + 16 hex bytes
    assert host_key_fingerprint(KEY_A) != host_key_fingerprint(KEY_B)


# --------------------------------------------------------------------------- #
# 1b. Pure policy — match / mismatch / no-pin / TOFU                           #
# --------------------------------------------------------------------------- #
def test_policy_matching_pin_proceeds():
    pol = SSHHostKeyPolicy(pinned_fingerprint=host_key_fingerprint(KEY_A))
    v = pol.verify("host.example", KEY_A, "ssh-ed25519")
    assert v.action == "match" and v.ok is True


def test_policy_changed_key_refuses_and_flags_mitm():
    # pin says KEY_A; server presents KEY_B → refuse + a flaggable mismatch
    pol = SSHHostKeyPolicy(pinned_fingerprint=host_key_fingerprint(KEY_A))
    v = pol.verify("host.example", KEY_B, "ssh-ed25519")
    assert v.action == "mismatch" and v.ok is False
    assert v.expected == [host_key_fingerprint(KEY_A)]
    f = host_key_mismatch_finding(_asset(), v)
    assert f.severity == Severity.HIGH and f.confidence == Confidence.HIGH
    assert f.source_tools == ["authscan"] and f.category == "A07:2021"
    assert "host key mismatch" in f.title.lower()
    assert "do not continue" in f.remediation.lower()
    # anonymization: no third-party tool/vendor names in user-facing strings
    blob = (f.title + f.remediation + f.evidence[0].description).lower()
    assert "paramiko" not in blob and "nessus" not in blob and "openssh" not in blob


def test_policy_no_pin_refuses_by_default():
    # safe-by-default: without a pin and without TOFU, do NOT blindly auto-accept
    v = SSHHostKeyPolicy().verify("host.example", KEY_A, "ssh-ed25519")
    assert v.action == "no_pin" and v.ok is False


def test_policy_tofu_opt_in_records_then_pins():
    pol = SSHHostKeyPolicy(tofu=True)
    first = pol.verify("host.example", KEY_A, "ssh-ed25519")
    assert first.action == "tofu_pin" and first.ok is True
    pol.record("host.example", KEY_A, "ssh-ed25519")
    # now the host is pinned: same key matches, a changed key is a mismatch
    assert pol.verify("host.example", KEY_A, "ssh-ed25519").action == "match"
    changed = pol.verify("host.example", KEY_B, "ssh-ed25519")
    assert changed.action == "mismatch" and changed.ok is False


def test_policy_known_hosts_dict_map():
    pol = SSHHostKeyPolicy(known_hosts={"h1": host_key_fingerprint(KEY_A)})
    assert pol.verify("h1", KEY_A).action == "match"
    assert pol.verify("h1", KEY_B).action == "mismatch"
    assert pol.verify("other-host", KEY_A).action == "no_pin"   # no pin for this host


def test_policy_accepts_md5_pin():
    pol = SSHHostKeyPolicy(pinned_fingerprint=host_key_fingerprint(KEY_A, "md5"))
    assert pol.verify("h", KEY_A).action == "match"
    assert pol.verify("h", KEY_B).action == "mismatch"


def test_policy_graceful_on_garbled_inputs(tmp_path):
    # empty key bytes and a missing/garbled known_hosts file must never raise
    assert SSHHostKeyPolicy().verify("h", b"").action == "no_pin"
    missing = SSHHostKeyPolicy(known_hosts=str(tmp_path / "nope"))
    assert missing.verify("h", KEY_A).action == "no_pin"
    garbled = tmp_path / "kh"
    garbled.write_text("not a valid known_hosts line\n|1|hashed|entry\n", encoding="utf-8")
    assert SSHHostKeyPolicy(known_hosts=str(garbled)).verify("h", KEY_A).action == "no_pin"


def test_policy_known_hosts_file_and_tofu_roundtrip(tmp_path):
    paramiko = pytest.importorskip("paramiko")
    key = paramiko.RSAKey.generate(2048)
    blob, ktype = key.asbytes(), key.get_name()
    # a pre-populated known_hosts file pins the host
    kh = tmp_path / "known_hosts"
    kh.write_text(f"myhost {ktype} {key.get_base64()}\n", encoding="utf-8")
    pol = SSHHostKeyPolicy(known_hosts=str(kh))
    assert pol.verify("myhost", blob, ktype).action == "match"
    assert pol.verify("myhost", KEY_B, ktype).action == "mismatch"
    # TOFU writes the key to an empty file, and a fresh policy then matches it
    kh2 = tmp_path / "kh2"
    kh2.write_text("", encoding="utf-8")
    tofu = SSHHostKeyPolicy(known_hosts=str(kh2), tofu=True)
    assert tofu.verify("newhost", blob, ktype).action == "tofu_pin"
    tofu.record("newhost", blob, ktype)
    assert "newhost" in kh2.read_text(encoding="utf-8")
    assert SSHHostKeyPolicy(known_hosts=str(kh2)).verify("newhost", blob, ktype).action == "match"


# --------------------------------------------------------------------------- #
# 1c. paramiko adapter — decisions come from the pure policy, no socket        #
# --------------------------------------------------------------------------- #
def test_adapter_accepts_match_returns_none():
    pol = SSHHostKeyPolicy(pinned_fingerprint=host_key_fingerprint(KEY_A))
    ad = PinnedHostKeyPolicy(pol)
    assert ad.missing_host_key(None, "h", _StubKey(KEY_A)) is None
    assert ad.verdict.action == "match"


def test_adapter_rejects_changed_key_with_sshexception():
    paramiko = pytest.importorskip("paramiko")
    pol = SSHHostKeyPolicy(pinned_fingerprint=host_key_fingerprint(KEY_A))
    ad = PinnedHostKeyPolicy(pol)
    with pytest.raises(paramiko.SSHException):
        ad.missing_host_key(None, "h", _StubKey(KEY_B))
    assert ad.verdict.action == "mismatch"


def test_adapter_no_pin_rejects_by_default():
    paramiko = pytest.importorskip("paramiko")
    ad = PinnedHostKeyPolicy(SSHHostKeyPolicy())
    with pytest.raises(paramiko.SSHException):
        ad.missing_host_key(None, "h", _StubKey(KEY_A))
    assert ad.verdict.action == "no_pin"


def test_adapter_tofu_records_and_accepts():
    pol = SSHHostKeyPolicy(tofu=True)
    ad = PinnedHostKeyPolicy(pol)
    assert ad.missing_host_key(None, "h", _StubKey(KEY_A, "ssh-rsa")) is None
    assert ad.verdict.action == "tofu_pin"
    # the key is now pinned in-memory → the pure policy would match it next time
    assert pol.verify("h", KEY_A).action == "match"


# --------------------------------------------------------------------------- #
# 1d. Runner wiring — a changed key surfaces the finding in the scan report    #
# --------------------------------------------------------------------------- #
def _fake_conn_with_verdict(action):
    class FakeConn:
        def __init__(self, host, credential, port=22, **kw):
            self.host = host
            self.error = f"SSH host-key verification failed: {action}"
            self.hostkey_verdict = HostKeyVerdict(
                action=action, ok=False, reason="possible machine-in-the-middle",
                fingerprint="SHA256:presented", host=host, key_type="ssh-ed25519",
                expected=["SHA256:good"])

        def open(self):
            return False

        def runner(self):
            return lambda c: ""

        def close(self):
            pass
    return FakeConn


def test_runner_surfaces_hostkey_mismatch_finding(monkeypatch):
    monkeypatch.setattr(runner_mod, "SSHConnector", _fake_conn_with_verdict("mismatch"))
    res = run_authenticated_scan(
        _asset(), Credential(name="c", kind="ssh_password", username="root", secret="pw"),
        authorized=True)
    assert res["connected"] is False and res["count"] == 1
    f = res["findings"][0]
    assert f.severity == Severity.HIGH and "host key mismatch" in f.title.lower()
    assert f.source_tools == ["authscan"]


def test_runner_no_pin_refusal_has_no_finding(monkeypatch):
    # a safe-by-default refusal (no pin) is a connection error, not an MITM finding
    monkeypatch.setattr(runner_mod, "SSHConnector", _fake_conn_with_verdict("no_pin"))
    res = run_authenticated_scan(
        _asset(), Credential(name="c", kind="ssh_password", username="root", secret="pw"),
        authorized=True)
    assert res["connected"] is False and res["findings"] == [] and res["count"] == 0


# --------------------------------------------------------------------------- #
# 2. Backport-aware CVE matching                                              #
# --------------------------------------------------------------------------- #
def test_deb_revision_compare():
    assert _deb_verrevcmp("1.1.1f-1ubuntu2.19", "1.1.1f-1ubuntu2.12") > 0
    assert _deb_verrevcmp("1.1.1f-1ubuntu2", "1.1.1f-1ubuntu2.12") < 0
    assert _deb_verrevcmp("1.1.1f-1ubuntu2.12", "1.1.1f-1ubuntu2.12") == 0
    assert _distro_of("1.1.1f-1ubuntu2.12") == "ubuntu"
    assert _distro_of("1.1.1d-0+deb10u8") == "debian"
    assert _distro_of("1.1.1n") is None          # bare upstream → map not consulted


def test_backported_revision_not_flagged():
    # Ubuntu focal backports CVE-2022-0778 into 1.1.1f-1ubuntu2.12; a revision
    # at/after it is NOT flagged even though upstream still reads "1.1.1f".
    assert match_pkg_cves("openssl", "1.1.1f-1ubuntu2.19") == []
    assert match_pkg_cves("openssl", "1.1.1d-0+deb10u8") == []   # Debian in-place backport


def test_older_revision_still_flagged():
    # an older distro revision (pre-backport) is still correctly flagged
    assert "CVE-2022-0778" in [c["cve"] for c in match_pkg_cves("openssl", "1.1.1f-1ubuntu2")]
    assert "CVE-2022-0778" in [c["cve"] for c in match_pkg_cves("openssl", "1.1.1d-0+deb10u3")]


def test_backport_is_per_cve_not_whole_package():
    # sudo focal backports Baron Samedit (CVE-2021-3156) into 1.8.31-1ubuntu1.2,
    # but NOT CVE-2023-22809 → only the backported CVE is dropped.
    patched = [c["cve"] for c in match_pkg_cves("sudo", "1.8.31-1ubuntu1.2")]
    assert "CVE-2021-3156" not in patched and "CVE-2023-22809" in patched
    older = [c["cve"] for c in match_pkg_cves("sudo", "1.8.31-1ubuntu1")]
    assert "CVE-2021-3156" in older and "CVE-2023-22809" in older


def test_backport_graceful_on_unknown_distro_or_pkg():
    # bare upstream (no distro revision) → backport map not consulted, flagged as before
    assert "CVE-2021-3156" in [c["cve"] for c in match_pkg_cves("sudo", "1.8.31")]
    # a package not in the backport seed is unaffected by it
    assert match_pkg_cves("openssl", "1.0.1f")      # Heartbleed era, still flagged
    # unknown distro tag → no crash, returns normal matches
    assert isinstance(match_pkg_cves("openssl", "1.1.1f-99weird3"), list)
