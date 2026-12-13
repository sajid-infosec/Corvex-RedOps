"""Distinct native findings stay distinct — and keep the same identity across runs.

Native engines report several checks under one category and location (every
manifest issue sits at "AndroidManifest.xml", every IPA issue under one MASVS id).
Without a rule id they shared a dedup key and Engagement.add_findings kept only
the first: a weak IPA lost 5 of its 13 issues and InsecureBankv2 lost 5 of 17.
Each native finding now carries a rule id derived from its check (native_rule_id);
the parts of a title that change between runs (counts, scores) are left out, so
retest and scheduled diffs still match a finding to its earlier self.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from pentestiq.integrations.mobile_native import analyze_mobile
from pentestiq.models import Asset, AssetType, Engagement
from pentestiq.models.finding import native_rule_id

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def samples(tmp_path):
    spec = importlib.util.spec_from_file_location("qa_make_samples", ROOT / "qa" / "make_samples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.OUT = str(tmp_path)
    return mod, tmp_path


# ------------------------------------------------------------------ the id itself
@pytest.mark.parametrize("a, b", [
    ("Kerberoastable accounts (1)", "Kerberoastable accounts (12)"),
    ("Credentials or tokens may be written to the system log (4 places)",
     "Credentials or tokens may be written to the system log"),
    ("System hardening index: 56/100", "System hardening index: 71/100"),
    ("App installs on Android versions that trust user-added CA certificates (minSdkVersion 15)",
     "App installs on Android versions that trust user-added CA certificates (minSdkVersion 21)"),
    ("krbtgt password not rotated in 400 days", "krbtgt password not rotated in 900 days"),
])
def test_rule_id_ignores_what_changes_between_runs(a, b):
    assert native_rule_id("x", a) == native_rule_id("x", b)


@pytest.mark.parametrize("a, b", [
    ("Hardcoded secret in desktop app (aws-access-key-id)",
     "Hardcoded secret in desktop app (generic-secret-assignment-unquoted)"),
    ("Default SNMP community string 'public'", "Default SNMP community string 'private'"),
    ("Mach-O allows stack execution (MH_ALLOW_STACK_EXECUTION)",
     "Mach-O allows unsigned executable memory"),
    ("Exported activity without permission guard: com.example.verylongcompany.product.feature.payments.ui.ConfirmTransferActivity",
     "Exported activity without permission guard: com.example.verylongcompany.product.feature.payments.ui.ConfirmRefundActivity"),
])
def test_rule_id_keeps_distinct_checks_apart(a, b):
    assert native_rule_id("x", a) != native_rule_id("x", b)


def test_rule_id_keeps_digits_inside_words_and_has_a_prefix():
    rid = native_rule_id("netdev", "SNMPv1/v2c community strings in use (weak, cleartext protocol)")
    assert rid.startswith("netdev-snmpv1-v2c-")
    assert native_rule_id("mobile", "") == "mobile"


# ------------------------------------------------------------------ mobile engine
def _titles(fs):
    return {f.title for f in fs}


@pytest.mark.parametrize("builder, name", [("make_ipa", "vulnerable.ipa"), ("make_apk", "vulnerable.apk")])
def test_every_distinct_mobile_issue_survives_the_engagement_merge(samples, builder, name):
    mod, out = samples
    getattr(mod, builder)()
    path = str(out / name)
    asset = Asset(type=AssetType.MOBILE, identifier=path)
    raw = analyze_mobile(asset, path)
    assert raw and all(f.rule_id and f.rule_id.startswith("mobile-") for f in raw)
    eng = Engagement(name="t")
    eng.add_findings(raw)
    assert _titles(eng.findings) == _titles(raw)
    assert len(eng.findings) == len(_titles(raw))


def test_a_rescan_keeps_the_same_identity(samples):
    mod, out = samples
    mod.make_ipa()
    path = str(out / "vulnerable.ipa")
    asset = Asset(type=AssetType.MOBILE, identifier=path)
    first, second = analyze_mobile(asset, path), analyze_mobile(asset, path)
    assert {f.dedup_key for f in first} == {f.dedup_key for f in second}
    eng = Engagement(name="t")
    eng.add_findings(first)
    n = len(eng.findings)
    eng.add_findings(second)                       # the same issues again merge, not double
    assert len(eng.findings) == n


def test_findings_saved_before_rule_ids_are_neither_doubled_nor_lost(samples):
    mod, out = samples
    mod.make_ipa()
    path = str(out / "vulnerable.ipa")
    asset = Asset(type=AssetType.MOBILE, identifier=path)
    new = analyze_mobile(asset, path)
    eng = Engagement(name="t")                     # an engagement saved by the old code:
    eng.add_findings([f.model_copy(update={"rule_id": None}) for f in new])
    eng.add_findings(new)                          # ...re-scanned by the new code
    titles = [f.title for f in eng.findings]
    assert sorted(set(titles)) == sorted(titles)   # nothing doubled
    assert set(titles) == _titles(new)             # nothing lost
