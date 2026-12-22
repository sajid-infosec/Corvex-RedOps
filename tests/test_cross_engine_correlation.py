"""N1 — cross-engine finding correlation.

When the native mobile/desktop analyzer and an external analysis service (MobSF)
or the optional binary-hardening library both report the same issue, the pair is
folded into one finding: both engines kept as sources, the higher severity. One
engine's several findings about one component/mitigation stay separate, and an
unrecognised finding is never touched.
"""
from __future__ import annotations

import pytest

from pentestiq.models import Asset, AssetType, Finding, correlate_engines
from pentestiq.models.enums import Confidence, Severity
from pentestiq.models.finding import _canonical_issue, _component_token

APK = Asset(type=AssetType.MOBILE, identifier="InsecureBankv2.apk")
IPA = Asset(type=AssetType.MOBILE, identifier="VulnBank.ipa")
EXE = Asset(type=AssetType.DESKTOP, identifier="app.exe")


def nf(asset, title, sev=Severity.MEDIUM, cat=None, refs=None, loc="AndroidManifest.xml",
       rule="r", tool="native-mobile"):
    return Finding(asset=asset, title=title, severity=sev, category=cat, references=refs or [],
                   location=loc, rule_id=rule, source_tools=[tool], confidence=Confidence.HIGH,
                   evidence=[], remediation="fix it")


def mobsf(asset, title, sev=Severity.MEDIUM, cat="mobile-manifest", refs=None):
    return Finding(asset=asset, title=title, severity=sev, category=cat, references=refs or [],
                   rule_id=None, source_tools=["mobsf"], confidence=Confidence.MEDIUM)


def titles(fs):
    return [f.title for f in fs]


# --------------------------------------------------------------- the core merge
def test_debuggable_native_and_service_become_one():
    native = nf(APK, "Application is debuggable (android:debuggable=true)", Severity.HIGH,
                "MASVS-RESILIENCE-2", ["CWE-489"])
    service = mobsf(APK, "Debug Enabled For App [android:debuggable=true]", Severity.MEDIUM)
    out = correlate_engines([native, service])
    assert len(out) == 1
    f = out[0]
    assert f.title == native.title                  # native wording leads
    assert set(f.source_tools) == {"native-mobile", "mobsf"}
    assert f.severity == Severity.HIGH              # the higher of the two


def test_allowbackup_and_janus_and_get_task_allow_pairs_merge():
    pairs = [
        (nf(APK, "Application data is backup-enabled (android:allowBackup)", Severity.LOW),
         mobsf(APK, "Application Data can be Backed up [android:allowBackup=true]", Severity.MEDIUM),
         Severity.MEDIUM),
        (nf(APK, "APK signed only with the v1 scheme (Janus, CVE-2017-13156)", Severity.MEDIUM),
         mobsf(APK, "Janus Vulnerability — app can be modified without breaking the signature", Severity.HIGH),
         Severity.HIGH),
        (nf(IPA, "iOS app is debuggable (get-task-allow=true)", Severity.HIGH, loc="Info.plist"),
         mobsf(IPA, "App can be debugged — Entitlement get-task-allow is enabled", Severity.MEDIUM),
         Severity.HIGH),
    ]
    for native, service, expected_sev in pairs:
        out = correlate_engines([native, service])
        assert len(out) == 1, native.title
        assert set(out[0].source_tools) == {"native-mobile", "mobsf"}
        assert out[0].severity == expected_sev


def test_ios_ats_and_file_sharing_merge_but_media_and_webcontent_stay():
    native = [
        nf(IPA, "App Transport Security disabled (NSAllowsArbitraryLoads=true)", Severity.MEDIUM, loc="Info.plist"),
        nf(IPA, "ATS disabled for media (NSAllowsArbitraryLoadsForMedia=true)", Severity.LOW, loc="Info.plist"),
        nf(IPA, "iTunes/Files file sharing enabled (UIFileSharingEnabled=true)", Severity.LOW, loc="Info.plist"),
    ]
    service = [
        mobsf(IPA, "App Transport Security NSAllowsArbitraryLoads is set to true", Severity.HIGH, "mobile-transport"),
        mobsf(IPA, "UIFileSharingEnabled is Enabled — app files are reachable over USB", Severity.MEDIUM),
    ]
    out = correlate_engines(native + service)
    # arbitrary-loads merged (high wins), media untouched, file-sharing merged
    assert len(out) == 3
    ats = [f for f in out if "NSAllowsArbitraryLoads=true" in f.title][0]
    assert set(ats.source_tools) == {"native-mobile", "mobsf"} and ats.severity == Severity.HIGH
    media = [f for f in out if "Media" in f.title][0]
    assert media.source_tools == ["native-mobile"]          # the media sub-issue is its own
    fs = [f for f in out if "file sharing" in f.title][0]
    assert set(fs.source_tools) == {"native-mobile", "mobsf"}


# ------------------------------------------------- exported components (per name)
def test_exported_components_merge_per_component_not_across():
    native = [
        nf(APK, "Exported activity without permission guard: .LoginActivity", Severity.MEDIUM),
        nf(APK, "Exported content provider can grant URI access: .FileProvider", Severity.HIGH),
    ]
    service = [
        mobsf(APK, "Activity (com.app.LoginActivity) is not Protected. [android:exported=true]", Severity.LOW),
        mobsf(APK, "Content Provider (com.app.FileProvider) is Shared with other apps", Severity.MEDIUM),
    ]
    out = correlate_engines(native + service)
    assert len(out) == 2                                     # two components, two findings
    login = [f for f in out if "LoginActivity" in f.title][0]
    fileprov = [f for f in out if "FileProvider" in f.title][0]
    assert set(login.source_tools) == {"native-mobile", "mobsf"}
    assert set(fileprov.source_tools) == {"native-mobile", "mobsf"}


def test_two_native_aspects_of_one_component_stay_separate():
    # native files two findings about the same provider; the service files one.
    native = [
        nf(APK, "Exported content provider can grant URI access: .FileProvider", Severity.HIGH),
        nf(APK, "Exported provider without permission guard: .FileProvider", Severity.MEDIUM),
    ]
    service = mobsf(APK, "Content Provider (com.app.FileProvider) is Exported", Severity.MEDIUM)
    out = correlate_engines(native + [service])
    assert len(out) == 2                                     # the two native aspects survive
    assert all(f.source_tools[0] == "native-mobile" for f in out)
    # the service duplicate folded into exactly one of them
    merged = [f for f in out if "mobsf" in f.source_tools]
    assert len(merged) == 1


def test_exported_without_a_component_name_is_not_merged():
    # neither finding names the component -> we can't be sure they're the same one
    a = nf(APK, "An exported activity has no permission guard", Severity.MEDIUM)
    b = mobsf(APK, "An activity is exported without protection", Severity.LOW)
    out = correlate_engines([a, b])
    assert len(out) == 2


# --------------------------------------------------------------- desktop hardening
def lief(asset, title, cat):
    return Finding(asset=asset, title=title, category=cat, severity=Severity.MEDIUM,
                   confidence=Confidence.MEDIUM, source_tools=["binary-hardening"])


def ndesk(asset, title, sev=Severity.MEDIUM, refs=None):
    return Finding(asset=asset, title=title, severity=sev, category=(refs or ["CWE-119"])[0],
                   references=refs or ["CWE-119"], location="app.exe", rule_id="d",
                   source_tools=["native-desktop"], confidence=Confidence.HIGH)


def test_desktop_native_and_library_mitigations_merge():
    native = [
        ndesk(EXE, "PE has no ASLR (DYNAMIC_BASE not set)", Severity.MEDIUM, ["CWE-1188"]),
        ndesk(EXE, "PE has no DEP/NX (NX_COMPAT not set)", Severity.MEDIUM, ["CWE-119"]),
        ndesk(EXE, "ELF has no stack canary", Severity.LOW, ["CWE-121"]),
    ]
    library = [
        lief(EXE, "No ASLR (DYNAMIC_BASE not set)", "hardening-aslr"),
        lief(EXE, "No DEP (NX_COMPAT not set)", "hardening-dep"),
        lief(EXE, "No stack canary (__stack_chk_fail absent)", "hardening-canary"),
    ]
    out = correlate_engines(native + library)
    assert len(out) == 3
    for f in out:
        assert set(f.source_tools) == {"native-desktop", "binary-hardening"}, f.title


def test_low_entropy_aslr_is_not_the_same_as_no_aslr():
    # "low-entropy ASLR" is a distinct native finding with no library counterpart
    native = [
        ndesk(EXE, "PE has no ASLR (DYNAMIC_BASE not set)", Severity.MEDIUM, ["CWE-1188"]),
        ndesk(EXE, "PE (x64) uses low-entropy ASLR (HIGH_ENTROPY_VA not set)", Severity.LOW, ["CWE-1188"]),
    ]
    library = [lief(EXE, "No ASLR (DYNAMIC_BASE not set)", "hardening-aslr")]
    out = correlate_engines(native + library)
    assert len(out) == 2
    no_aslr = [f for f in out if "no ASLR" in f.title][0]
    low = [f for f in out if "low-entropy" in f.title][0]
    assert set(no_aslr.source_tools) == {"native-desktop", "binary-hardening"}
    assert low.source_tools == ["native-desktop"]           # untouched


# --------------------------------------------------------------- safety / no-op
def test_unrecognised_findings_are_untouched_and_in_order():
    fs = [
        nf(APK, "Cleartext HTTP endpoint found in code", Severity.LOW, loc="classes.dex"),
        mobsf(APK, "Some novel issue the classifier does not know", Severity.HIGH),
        nf(APK, "Hardcoded key: db_password: hun…r2 (14 chars)", Severity.MEDIUM, loc="strings.xml"),
    ]
    out = correlate_engines(fs)
    assert titles(out) == titles(fs)                        # same objects, same order


def test_same_tool_duplicates_are_not_merged_by_correlation():
    # two native findings that map to one key but come from the same engine
    a = nf(APK, "Application is debuggable (android:debuggable=true)", Severity.HIGH)
    b = nf(APK, "Application is debuggable (android:debuggable=true)", Severity.HIGH)
    out = correlate_engines([a, b])
    assert len(out) == 2                                     # correlation only joins across engines


def test_evidence_and_references_are_preserved_on_merge():
    from pentestiq.models.finding import Evidence
    native = nf(APK, "Application is debuggable (android:debuggable=true)", Severity.MEDIUM,
                refs=["CWE-489", "MASVS-RESILIENCE-2"])
    native.evidence = [Evidence(type="config", ref="AndroidManifest.xml", description="android:debuggable=true")]
    service = mobsf(APK, "Debug Enabled For App", Severity.HIGH, refs=["CWE-489", "owasp-mobile:M10"])
    service.evidence = [Evidence(type="log", ref="mobsf", description="debuggable flag set")]
    out = correlate_engines([native, service])
    assert len(out) == 1
    f = out[0]
    assert f.severity == Severity.HIGH
    assert len(f.evidence) == 2
    assert "owasp-mobile:M10" in f.references and "MASVS-RESILIENCE-2" in f.references


def test_same_issue_on_two_different_apps_does_not_merge():
    a = nf(APK, "Application is debuggable (android:debuggable=true)")
    b = mobsf(IPA, "Debug Enabled For App")       # a different asset
    out = correlate_engines([a, b])
    assert len(out) == 2


# --------------------------------------------------------------- unit: helpers
@pytest.mark.parametrize("title,expected", [
    ("Exported activity without permission guard: .LoginActivity", "loginactivity"),
    ("Activity (com.app.LoginActivity) is not Protected.", "loginactivity"),
    ("Exported provider: com.x.y.FileProvider", "fileprovider"),
    ("An exported activity has no guard", ""),
    ("iTunes/Files file sharing enabled (UIFileSharingEnabled=true)", ""),
])
def test_component_token(title, expected):
    assert _component_token(title) == expected


def test_canonical_issue_returns_none_for_plain_findings():
    assert _canonical_issue(nf(APK, "Cleartext traffic permitted to 10 host(s)", loc="classes.dex")) is None
    assert _canonical_issue(nf(APK, "Hardcoded secret: api_key: ab…yz (20 chars)")) is None
