"""P2-9 Authenticated-scan depth — OS package→CVE audit, honest WinRM, CIS pack.

All checks are pure functions over supplied command output (no live host), so
every case here feeds canned output in. Covers happy path + graceful-degrade.
"""
import pytest

from pentestiq.models import Asset, AssetType, Severity
from pentestiq.vault import Credential
from pentestiq.authscan import (
    run_local_checks, run_authenticated_scan, AuthScanError,
    check_os_packages, parse_dpkg, parse_rpm, match_pkg_cves,
    check_world_writable_files, check_unowned_suid,
    check_empty_password_accounts, check_cron_world_writable,
    winrm_audit, WinRMConnector, WINRM_NOTE,
)


def _asset():
    return Asset(type=AssetType.INFRA, identifier="10.0.0.5")


# --------------------------------------------------------------------------- #
# 1. OS package → CVE audit                                                   #
# --------------------------------------------------------------------------- #
DPKG = """Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
||/ Name           Version          Architecture Description
+++-==============-================-============-=============================
ii  openssl        1.1.1f-1ubuntu2  amd64        Secure Sockets Layer toolkit
ii  openssh-server 1:8.2p1-4ubuntu0 amd64        secure shell (SSH) server
ii  bash           5.0-6ubuntu1     amd64        GNU Bourne Again SHell
rc  oldpkg         1.0              amd64        removed, config files remain
ii  libc6:amd64    2.31-0ubuntu9    amd64        GNU C Library"""

RPM = """openssl-1.0.2k-19.el7.x86_64
openssh-server-7.4p1-21.el7.x86_64
glibc-2.17-317.el7.x86_64
python3-3.6.8-47.el7.noarch
bash-5.1.8-4.el8.x86_64"""


def test_parse_dpkg():
    pairs = parse_dpkg(DPKG)
    d = dict(pairs)
    # headers, the +++ rule, and the 'rc' (removed) row are skipped
    assert "oldpkg" not in d
    assert d["openssl"] == "1.1.1f-1ubuntu2"
    assert d["openssh-server"] == "1:8.2p1-4ubuntu0"   # epoch preserved in raw version
    assert d["libc6"] == "2.31-0ubuntu9"               # :amd64 multiarch tag stripped
    assert len(pairs) == 4


def test_parse_rpm():
    d = dict(parse_rpm(RPM))
    # multi-hyphen name reconstructed correctly; version is the NVR middle field
    assert d["openssh-server"] == "7.4p1"
    assert d["openssl"] == "1.0.2k"
    assert d["glibc"] == "2.17"
    assert d["python3"] == "3.6.8"      # .noarch stripped


def test_cve_match_seeded_vulnerable():
    cves = [c["cve"] for c in match_pkg_cves("openssl", "1.0.1f")]
    assert "CVE-2014-0160" in cves      # Heartbleed, from the package seed
    # sudo from the seed, version-aware
    assert "CVE-2021-3156" in [c["cve"] for c in match_pkg_cves("sudo", "1.8.31")]


def test_cve_match_no_match_on_patched():
    assert match_pkg_cves("openssl", "3.0.13") == []    # newer than every fixed
    assert match_pkg_cves("sudo", "1.9.15") == []
    assert match_pkg_cves("bash", "5.1") == []          # > 4.4


def test_cve_match_reuses_infra_dataset():
    # nginx is NOT in the package seed — these CVEs come from the reused infra
    # service/product dataset (imported, not copied).
    cves = [c["cve"] for c in match_pkg_cves("nginx", "1.18.0")]
    assert cves and all(c.startswith("CVE-") for c in cves)
    assert any(c["source"] == "infra-dataset" for c in match_pkg_cves("nginx", "1.18.0"))
    # a package covered by BOTH seed and infra dedupes by CVE id
    oss = match_pkg_cves("openssh-server", "8.2p1")
    assert len(set(c["cve"] for c in oss)) == len(oss)
    assert "CVE-2024-6387" in [c["cve"] for c in oss]   # regreSSHion (seed)


def test_check_os_packages_emits_finding_per_vulnerable_pkg():
    def run(cmd):
        return DPKG if cmd.startswith("dpkg") else ""
    fs = check_os_packages(run, _asset())
    titles = {f.title: f for f in fs}
    assert any("openssh-server" in t for t in titles)
    oss = [f for t, f in titles.items() if "openssh-server" in t][0]
    assert oss.severity == Severity.CRITICAL          # regreSSHion
    assert "CVE-2024-6387" in oss.references
    assert oss.category == "A06:2021" and oss.source_tools == ["authscan"]
    # bash 5.0 and libc6 2.31 are patched past the seed floor → no finding
    assert not any("bash" in t for t in titles)


def test_check_os_packages_graceful_empty():
    assert check_os_packages(lambda c: "", _asset()) == []
    assert parse_dpkg("") == [] and parse_rpm("") == []
    assert match_pkg_cves("openssl", "") == []


# --------------------------------------------------------------------------- #
# 2. Honest WinRM — a note and ZERO fabricated findings                       #
# --------------------------------------------------------------------------- #
def test_winrm_is_honest_no_fake_findings():
    asset = Asset(type=AssetType.INFRA, identifier="win01.corp")
    res = winrm_audit(asset, Credential(name="w", kind="winrm", username="a", secret="x"),
                      authorized=True)
    assert res["executed"] is False and res["connected"] is False
    assert res["findings"] == [] and res["count"] == 0
    assert "WinRM" in res["reason"] and res["reason"] == WINRM_NOTE
    assert WinRMConnector("h").available() is False


def test_winrm_requires_authorization():
    with pytest.raises(AuthScanError):
        winrm_audit(_asset(), None, authorized=False)


def test_runner_routes_winrm_credential_to_honest_path():
    # no runner injected + a winrm credential → honest not-executed result,
    # NOT an SSH attempt, and definitely no fabricated findings.
    res = run_authenticated_scan(
        _asset(), Credential(name="w", kind="winrm", username="a", secret="x"),
        authorized=True)
    assert res["executed"] is False and res["count"] == 0 and res["findings"] == []


# --------------------------------------------------------------------------- #
# 3. CIS-aligned Linux checks pack                                            #
# --------------------------------------------------------------------------- #
def test_cis_world_writable_files():
    def run(cmd):
        if cmd.startswith("find / -xdev -type f -perm -0002"):
            return "/etc/ld.so.preload\n/opt/app/run.sh\n"
        return ""
    fs = check_world_writable_files(run, _asset())
    assert len(fs) == 1 and "World-writable files" in fs[0].title
    assert fs[0].severity == Severity.HIGH     # a hit under /etc escalates


def test_cis_world_writable_non_system_is_medium():
    def run(cmd):
        return "/srv/data/notes.txt" if "-perm -0002" in cmd else ""
    fs = check_world_writable_files(run, _asset())
    assert fs and fs[0].severity == Severity.MEDIUM


def test_cis_unowned_suid_and_collision_safety():
    def run(cmd):
        if "-perm -4000" in cmd and "-printf" in cmd:
            return "1001 1001 /opt/legacy/suidtool\nroot root /usr/bin/sudo\n"
        return ""
    fs = check_unowned_suid(run, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.HIGH
    assert "suidtool" in fs[0].evidence[0].description
    # a plain path list (e.g. the generic SUID command's output) yields nothing —
    # "unowned" can't be confirmed without owner columns.
    assert check_unowned_suid(lambda c: "/usr/bin/find\n/usr/bin/passwd", _asset()) == []


def test_cis_empty_password_accounts():
    def run(cmd):
        if cmd.startswith("cat /etc/shadow"):
            return ("root:$6$salt$hash:19000:0:99999:7:::\n"
                    "news::19000:0:99999:7:::\n"
                    "daemon:*:19000:0:99999:7:::\n")
        return ""
    fs = check_empty_password_accounts(run, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.CRITICAL
    assert "news" in fs[0].title                 # only the empty-field account
    assert "daemon" not in fs[0].title           # '*' is locked, not empty


def test_cis_cron_world_writable():
    def run(cmd):
        if cmd.startswith("ls -ld /etc/crontab"):
            return ("drwxrwxrwx 2 root root 4096 Jan  1 /etc/cron.d\n"
                    "-rw-r--r-- 1 root root 120 Jan  1 /etc/crontab\n")
        return ""
    fs = check_cron_world_writable(run, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.HIGH
    assert "/etc/cron.d" in fs[0].evidence[0].description


def test_cis_checks_graceful_empty():
    empty = lambda c: ""
    for chk in (check_world_writable_files, check_unowned_suid,
                check_empty_password_accounts, check_cron_world_writable):
        assert chk(empty, _asset()) == []


# --------------------------------------------------------------------------- #
# Integration: the depth packs are registered in the credentialed scan        #
# --------------------------------------------------------------------------- #
def test_depth_checks_registered_in_run_local_checks():
    # a single stub that answers the package inventory → run_local_checks (used
    # by the full authenticated scan) surfaces the package finding.
    def run(cmd):
        return DPKG if cmd.startswith("dpkg") else ""
    fs = run_local_checks(run, _asset())
    assert any("Outdated package" in f.title for f in fs)


def test_run_local_checks_graceful_when_nothing_answers():
    assert run_local_checks(lambda c: "", _asset()) == []
