"""Authenticated-scan breadth — more package ecosystems (Alpine apk / Arch pacman
+ more product→CVE mappings) and more CIS-aligned Linux checks.

Every check is a pure function over supplied command output (no live host), so
each case feeds canned output in. Per new CIS control: fires on a crafted bad
fixture, silent on a compliant one, graceful on absent/garbage input. Per new
ecosystem: a sample inventory → a vulnerable-package finding; malformed degrades.
Non-live by construction (no @pytest.mark.live needed).
"""
import pytest

from pentestiq.models import Asset, AssetType, Severity, Confidence
from pentestiq.authscan import (
    run_local_checks, check_os_packages,
    parse_apk, parse_pacman, match_pkg_cves,
    check_auditd_enabled, check_sticky_bit_world_writable_dirs,
    check_root_path_integrity, check_uid_zero_accounts, check_weak_password_hashes,
)


def _asset():
    return Asset(type=AssetType.INFRA, identifier="10.0.0.5")


# =========================================================================== #
# (A) More OS-package ecosystems: Alpine apk + Arch pacman                    #
# =========================================================================== #

# Alpine's /lib/apk/db/installed: APKINDEX records, blank-line separated,
# `P:` package name, `V:` version with an `-rN` apk revision.
APK_DB = """C:Q1n3+h1Xf0b2e=
P:musl
V:1.2.2-r7
A:x86_64
S:383509
I:622592

P:openssl
V:1.0.1f-r0
A:x86_64
L:OpenSSL-2.0

P:sqlite-libs
V:3.30.1-r2
A:x86_64"""

# Arch's `pacman -Q`: "name version" per line, version carrying the `-pkgrel`.
PACMAN_Q = """acl 2.3.1-1
openssl 3.0.8-1
sudo 1.8.31-1
glibc 2.37-2
"""


def test_parse_apk_installed_db():
    d = dict(parse_apk(APK_DB))
    # P:/V: records parsed; the Alpine `-rN` revision is dropped to clean upstream
    assert d["openssl"] == "1.0.1f"
    assert d["musl"] == "1.2.2"
    assert d["sqlite-libs"] == "3.30.1"
    assert len(d) == 3


def test_parse_pacman_query():
    d = dict(parse_pacman(PACMAN_Q))
    # the trailing pkgrel (`-1`, `-2`) is stripped so the compare is upstream-only
    assert d["openssl"] == "3.0.8"
    assert d["sudo"] == "1.8.31"
    assert d["glibc"] == "2.37"
    # epoch is dropped too
    assert dict(parse_pacman("foo 2:1.4.0-3"))["foo"] == "1.4.0"


def test_apk_inventory_yields_vulnerable_finding():
    # a credentialed Alpine host: cat the installed DB → vulnerable-package findings
    def run(cmd):
        return APK_DB if cmd.startswith("cat /lib/apk/db/installed") else ""
    fs = check_os_packages(run, _asset())
    titles = {f.title: f for f in fs}
    # openssl 1.0.1f is pre-Heartbleed and is NOT wrongly backport-suppressed
    oss = [f for t, f in titles.items() if "openssl" in t]
    assert oss and "CVE-2014-0160" in oss[0].references          # Heartbleed
    assert oss[0].confidence == Confidence.MEDIUM                 # package-scan style
    assert oss[0].category == "A06:2021" and oss[0].source_tools == ["authscan"]
    # sqlite-libs 3.30.1 → the new sqlite3 seed entry (via the apk name alias)
    assert any("sqlite-libs" in t for t in titles)
    # musl has no seed/mapping → no false finding
    assert not any("musl" in t for t in titles)


def test_pacman_inventory_yields_vulnerable_finding():
    def run(cmd):
        return PACMAN_Q if cmd.startswith("pacman -Q") else ""
    fs = check_os_packages(run, _asset())
    titles = {f.title: f for f in fs}
    # sudo 1.8.31 → Baron Samedit (seed), version-aware, HIGH
    sudo = [f for t, f in titles.items() if "sudo" in t]
    assert sudo and sudo[0].severity == Severity.HIGH
    assert "CVE-2021-3156" in sudo[0].references
    # openssl 3.0.8 and glibc 2.37 are patched past every seed/infra floor → silent
    assert not any("openssl" in t for t in titles)
    assert not any("glibc" in t for t in titles)


def test_new_pkg_cve_seed_entries_fire_and_patched_is_silent():
    # five OS packages the service/product infra dataset doesn't carry, matched via
    # their dpkg/rpm/apk names; version-aware (vulnerable iff installed < fixed).
    assert "CVE-2022-35737" in [c["cve"] for c in match_pkg_cves("libsqlite3-0", "3.30.0")]
    assert "CVE-2022-29824" in [c["cve"] for c in match_pkg_cves("libxml2", "2.9.10")]
    assert "CVE-2021-20231" in [c["cve"] for c in match_pkg_cves("libgnutls30", "3.6.15")]
    assert "CVE-2022-42898" in [c["cve"] for c in match_pkg_cves("krb5-libs", "1.17")]
    assert "CVE-2022-25236" in [c["cve"] for c in match_pkg_cves("libexpat1", "2.2.9")]
    # patched versions emit nothing
    assert match_pkg_cves("libsqlite3-0", "3.39.2") == []        # == fixed → not <
    assert match_pkg_cves("expat", "2.4.5") == []
    assert match_pkg_cves("sqlite", "") == []                    # graceful empty version


def test_new_product_mappings_reuse_infra_dataset():
    # split-package names (nginx-core/-full/-common) resolve to the same infra
    # product as the bare service name — the reused dataset, not a copy.
    base = [c["cve"] for c in match_pkg_cves("nginx", "1.18.0")]
    assert base and all(c.startswith("CVE-") for c in base)
    for alias in ("nginx-core", "nginx-full", "nginx-common"):
        assert [c["cve"] for c in match_pkg_cves(alias, "1.18.0")] == base
    # a mapping to a dataset key that contains a space ("docker api") still resolves
    assert match_pkg_cves("docker-ce", "18.09.0") == match_pkg_cves("docker.io", "18.09.0")


def test_apk_pacman_malformed_degrades_gracefully():
    assert parse_apk("") == [] and parse_pacman("") == []
    # garbage / partial records never raise and yield nothing usable
    assert parse_apk("not an apk db\n\n\nP:\n") == []
    assert parse_apk("P:halfrecord") == []                       # P: with no V:
    assert parse_pacman("one two three\n\nx") == []              # wrong field count
    # check_os_packages over pure garbage → no findings, no crash
    assert check_os_packages(lambda c: "###garbage###", _asset()) == []


# =========================================================================== #
# (B) More CIS-aligned Linux checks (read live command output, offline)       #
# =========================================================================== #

def test_cis_auditd_enabled():
    # a not-running state fires; an enabled/unknown/absent state does not
    for bad in ("disabled", "masked", "not-found"):
        fs = check_auditd_enabled(lambda c, b=bad: b, _asset())
        assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
        assert any("§4.1" in r for r in fs[0].references)
        assert "CWE-778" in fs[0].references
    assert check_auditd_enabled(lambda c: "enabled", _asset()) == []
    assert check_auditd_enabled(lambda c: "static", _asset()) == []   # unknown → no guess


def test_cis_sticky_bit_world_writable_dirs():
    def bad(cmd):
        if "-perm -0002" in cmd:
            return ("drwxrwxrwx 2 root root 4096 Jan  1 2024 /scratch/pub\n"
                    "drwxrwxrwt 2 root root 4096 Jan  1 2024 /tmp\n")   # sticky one is fine
        return ""
    fs = check_sticky_bit_world_writable_dirs(bad, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
    assert "/scratch/pub" in fs[0].evidence[0].description
    assert "/tmp" not in fs[0].evidence[0].description               # sticky → not flagged
    assert any("§1.1" in r for r in fs[0].references) and "CWE-732" in fs[0].references
    # a compliant host (all world-writable dirs carry the sticky bit) → silent
    assert check_sticky_bit_world_writable_dirs(
        lambda c: "drwxrwxrwt 2 root root 4096 Jan 1 2024 /tmp" if "-perm -0002" in c else "",
        _asset()) == []
    # a plain path list (no mode column) can't confirm sticky → nothing
    assert check_sticky_bit_world_writable_dirs(lambda c: "/tmp\n/var/tmp", _asset()) == []


def test_cis_root_path_integrity():
    # a '.' element and an empty element each fire
    assert check_root_path_integrity(lambda c: "/usr/local/bin:/usr/bin:.:/bin", _asset())
    empty = check_root_path_integrity(lambda c: "/usr/bin::/sbin", _asset())
    assert len(empty) == 1 and empty[0].severity == Severity.MEDIUM
    assert any("§6.2" in r for r in empty[0].references) and "CWE-426" in empty[0].references
    # a clean absolute PATH → silent; a non-PATH value → silent (can't assert)
    assert check_root_path_integrity(lambda c: "/usr/local/sbin:/usr/sbin:/usr/bin", _asset()) == []
    assert check_root_path_integrity(lambda c: "$PATH", _asset()) == []
    assert check_root_path_integrity(lambda c: "", _asset()) == []


def test_cis_uid_zero_accounts():
    def bad(cmd):
        if cmd.startswith("cat /etc/passwd"):
            return ("root:x:0:0:root:/root:/bin/bash\n"
                    "toor:x:0:0::/root:/bin/bash\n"            # second UID-0 account
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        return ""
    fs = check_uid_zero_accounts(bad, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.CRITICAL
    listed = fs[0].title.split("UID 0: ", 1)[1]
    assert listed == "toor"                 # only the extra account, root not re-listed
    assert any("§6.2" in r for r in fs[0].references) and "CWE-250" in fs[0].references
    # only root has UID 0 → silent
    good = lambda c: ("root:x:0:0:root:/root:/bin/bash\n"
                      "bin:x:1:1:bin:/bin:/usr/sbin/nologin") if c.startswith("cat /etc/passwd") else ""
    assert check_uid_zero_accounts(good, _asset()) == []


def test_cis_weak_password_hashes():
    def bad(cmd):
        if cmd.startswith("cat /etc/shadow"):
            return ("root:$1$abcd$0123456789abcdef0:19000:0:99999:7:::\n"   # MD5
                    "legacy:" + "ab12CD34ef56X" + ":19000::::\n"            # 13-char DES
                    "ok:$6$salt$longhash:19000:0:99999:7:::\n"             # SHA-512 (fine)
                    "locked:!:19000::::\n")                                 # locked (fine)
        return ""
    fs = check_weak_password_hashes(bad, _asset())
    assert len(fs) == 1 and fs[0].severity == Severity.HIGH
    desc = fs[0].evidence[0].description
    assert "root" in desc and "legacy" in desc
    assert "ok" not in desc and "locked" not in desc            # strong/locked not flagged
    assert any("§5.3" in r for r in fs[0].references) and "CWE-916" in fs[0].references
    # a host where every usable password is SHA-512 / yescrypt → silent
    good = lambda c: ("root:$6$s$h:19000::::\nsvc:$y$j9T$h:19000::::\nnobody:*:19000::::"
                      if c.startswith("cat /etc/shadow") else "")
    assert check_weak_password_hashes(good, _asset()) == []


def test_new_cis_checks_graceful_on_absent_input():
    empty = lambda c: ""
    for chk in (check_auditd_enabled, check_sticky_bit_world_writable_dirs,
                check_root_path_integrity, check_uid_zero_accounts,
                check_weak_password_hashes):
        assert chk(empty, _asset()) == []


def test_new_cis_checks_registered_in_run_local_checks():
    # run_local_checks (used by the full authenticated scan) runs the new CIS pack:
    # a stub answering only `systemctl is-enabled auditd` surfaces the auditd gap.
    def run(cmd):
        return "disabled" if cmd.startswith("systemctl is-enabled auditd") else ""
    fs = run_local_checks(run, _asset())
    assert any("Audit daemon" in f.title for f in fs)
    # and a UID-0 backdoor surfaces through the same aggregate entry point
    def run2(cmd):
        return ("root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash"
                if cmd.startswith("cat /etc/passwd") else "")
    assert any("UID 0" in f.title for f in run_local_checks(run2, _asset()))


# One stub that answers every credentialed command with a non-compliant fixture,
# so the FULL authscan check set (old + new) fires at once.
_DES13 = "ab12CD34ef56X"


def _all_bad(cmd):
    if cmd.startswith("sudo -n -l"):
        return "(ALL) NOPASSWD: /usr/bin/vim"
    if cmd.startswith("ls -l /etc/passwd"):
        return ("-rw-rw-rw- 1 root root 2400 Jan 1 2024 /etc/passwd\n"
                "-rw-r--r-- 1 root shadow 1200 Jan 1 2024 /etc/shadow")      # WW passwd + readable shadow
    if "-printf" in cmd:                                                      # unowned SUID
        return "1001 1001 /opt/legacy/suidtool\n"
    if cmd.startswith("find / -perm -4000"):                                  # GTFOBins SUID
        return "/usr/bin/find\n"
    if cmd.startswith("dpkg -l"):
        return ("ii  openssl 1.1.1f-1 amd64 x\n"
                "ii  sudo 1.8.31-1 amd64 x")
    if "type f" in cmd and "-perm -0002" in cmd:                             # WW files
        return "/etc/ld.so.preload\n"
    if "type d" in cmd and "-perm -0002" in cmd:                             # WW dir w/o sticky
        return "drwxrwxrwx 2 root root 4096 Jan 1 2024 /scratch/pub\n"
    if cmd.startswith("cat /etc/shadow"):                                     # empty pw + weak hash
        return ("root:$1$ab$cd:19000:0:99999:7:::\n"
                "news::19000:0:99999:7:::\n"
                "legacy:" + _DES13 + ":19000::::\n")
    if cmd.startswith("ls -ld /etc/crontab"):                                 # WW cron
        return "drwxrwxrwx 2 root root 4096 Jan 1 2024 /etc/cron.d\n"
    if cmd.startswith("systemctl is-enabled auditd"):
        return "disabled"
    if cmd.startswith('echo "$PATH"'):
        return "/usr/bin:.:/bin"
    if cmd.startswith("cat /etc/passwd"):
        return "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash"
    return ""


def test_every_authscan_check_has_a_distinct_dedup_key():
    # With every check firing, each finding must keep its own identity: the dedup
    # key (asset|category|location) must be unique, or one check's finding would
    # swallow another's at persist/retest time. Guards the shared category+location
    # collisions (A05/filesystem, A02:/etc/shadow) the new checks had to avoid.
    fs = run_local_checks(_all_bad, _asset())
    assert len(fs) >= 12                                   # old + new packs all fired
    keys = [f.dedup_key for f in fs]
    assert len(set(keys)) == len(keys), "dedup-key collision between authscan checks"
    # the new checks are represented alongside the originals
    titles = " || ".join(f.title for f in fs)
    for needle in ("Audit daemon", "sticky bit", "Root PATH", "UID 0",
                   "Weak password hash", "Outdated package"):
        assert needle in titles
