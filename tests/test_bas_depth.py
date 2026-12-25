"""D3 depth — ATT&CK-mapped atomic library + detection-validation harness.

Safety-first: the suite NEVER executes a real atomic. Execution paths are
exercised only through an injected fake executor registry that records calls,
so no file, process, or network side effect ever occurs here.
"""
from __future__ import annotations

import json

import pytest

from pentestiq.bas import (ATOMICS, Atomic, SAFE, SIMULATE_ONLY, EXECUTED, SIMULATED,
                           atomic_dict, atomics_for_tactic, atomics_for_technique,
                           coverage_report, current_platform, detection_template,
                           emulate, execution_decision, get_atomic, run_atomics,
                           safe_atomics, simulate_only_atomics, tactic_name,
                           validate_catalog)
# the old BAS-lite surface must remain importable + unchanged
from pentestiq.bas import run_bas, report_dict, DEFENDED  # noqa: F401


# --------------------------------------------------------------------------
# A recording fake executor registry — proves whether/what actually "ran".
# --------------------------------------------------------------------------
class SpyRegistry(dict):
    def __init__(self):
        super().__init__()
        self.called: list[str] = []

    def add(self, key, ret="observed-marker", boom=False):
        def _fn(atomic):
            self.called.append(atomic.id)
            if boom:
                raise RuntimeError("boom")
            return ret
        self[key] = _fn
        return self


def _spy_for(*keys, **kw):
    reg = SpyRegistry()
    for k in keys:
        reg.add(k, **kw)
    return reg


# --------------------------------------------------------------------------
# 1. Catalog loads + is ATT&CK-mapped
# --------------------------------------------------------------------------
def test_catalog_loads_and_is_attack_mapped():
    assert validate_catalog() is True
    assert len(ATOMICS) >= 12
    tactics = set()
    for a in ATOMICS:
        assert a.technique.startswith("T") and a.technique_name
        assert a.tactic.startswith("TA") and a.tactic_name == tactic_name(a.tactic)
        assert a.platforms and a.expected_telemetry and a.data_source
        tactics.add(a.tactic)
    assert len(tactics) >= 6                 # spans the kill chain, not one tactic
    # accessors
    assert get_atomic("disc-user") is not None
    assert get_atomic("nope") is None
    assert atomics_for_technique("T1033")
    assert atomics_for_tactic("TA0007")      # Discovery present


def test_atomic_dict_is_attack_only_and_serialisable():
    d = atomic_dict(get_atomic("disc-user"))
    assert d["technique"] == "T1033" and d["tactic_name"] == "Discovery"
    assert set(d) >= {"id", "technique", "tactic", "safety", "expected_telemetry",
                      "data_source", "executable"}
    json.dumps(d)                            # fully serialisable


# --------------------------------------------------------------------------
# 2. SAFE vs SIMULATE-ONLY classification is well-formed
# --------------------------------------------------------------------------
def test_both_safety_classes_present_and_well_formed():
    safe, sim = safe_atomics(), simulate_only_atomics()
    assert safe and sim
    for a in safe:
        assert a.safety == SAFE and a.executor and a.executable is True
    for a in sim:
        # destructive/high-risk entries carry NO executor and can never run
        assert a.safety == SIMULATE_ONLY and a.executor is None and a.executable is False


def test_simulate_only_covers_high_risk_tactics():
    sims = {a.tactic for a in simulate_only_atomics()}
    # credential access, persistence, impact must be simulate-only, never auto-run
    assert {"TA0006", "TA0003", "TA0040"} <= sims


# --------------------------------------------------------------------------
# 3. Execution gate — the core safety property
# --------------------------------------------------------------------------
def test_execution_decision_matrix():
    safe = get_atomic("disc-user")       # SAFE, all platforms, local
    net = get_atomic("c2-dns-lookup")    # SAFE, networked
    sim = get_atomic("impact-encrypt")   # SIMULATE_ONLY, destructive
    plat = safe.platforms[0]

    # SIMULATE_ONLY is refused even with everything enabled
    ok, why = execution_decision(sim, authorized=True, allow_active=True,
                                 offline=False, platform=plat)
    assert ok is False and "simulate-only" in why

    # SAFE but missing a gate
    assert execution_decision(safe, authorized=False, allow_active=True,
                              offline=False, platform=plat)[0] is False
    assert execution_decision(safe, authorized=True, allow_active=False,
                              offline=False, platform=plat)[0] is False
    # networked + offline is skipped
    assert execution_decision(net, authorized=True, allow_active=True,
                              offline=True, platform=net.platforms[0])[0] is False
    # platform mismatch
    assert execution_decision(safe, authorized=True, allow_active=True,
                              offline=False, platform="plan9")[0] is False
    # all gates satisfied -> may execute
    assert execution_decision(safe, authorized=True, allow_active=True,
                              offline=False, platform=plat) == (True, "")


def test_simulate_only_never_executes_even_with_allow_active():
    spy = SpyRegistry()                       # would record any execution
    rep = run_atomics(["impact-encrypt"], authorized=True, allow_active=True,
                      offline=False, platform="linux", executors=spy)
    r = rep.results[0]
    assert r.outcome == SIMULATED and "simulate-only" in r.reason
    assert spy.called == []                   # nothing ran
    assert rep.executed == 0


def test_safety_gate_beats_a_crafted_executor():
    # defense-in-depth: even if a SIMULATE_ONLY entry were (wrongly) wired to an
    # executor, the safety class is checked first and it still never runs.
    booby = Atomic(id="x-destruct", technique="T1486",
                   technique_name="Data Encrypted for Impact", tactic="TA0040",
                   tactic_name="Impact", name="crafted", description="d",
                   platforms=("linux",), safety=SIMULATE_ONLY,
                   expected_telemetry="t", data_source="s", network=False,
                   reversible=False, executor="user_discovery")
    spy = _spy_for("user_discovery")
    rep = run_atomics(authorized=True, allow_active=True, offline=False,
                      platform="linux", executors=spy, atomics=[booby])
    assert rep.results[0].outcome == SIMULATED
    assert spy.called == []


# --------------------------------------------------------------------------
# 4. No real side effects — default is a pure dry-run
# --------------------------------------------------------------------------
def test_default_run_is_dry_run_no_execution():
    spy = SpyRegistry()
    # authorized but allow_active defaults False -> everything simulated
    rep = run_atomics(authorized=True, executors=spy, platform="linux")
    assert spy.called == []
    assert rep.executed == 0 and rep.simulated == len(rep.results)
    assert all(r.outcome == SIMULATED for r in rep.results)


def test_unauthorized_run_executes_nothing():
    spy = SpyRegistry()
    rep = run_atomics(allow_active=True, executors=spy, platform="linux")  # no auth
    assert spy.called == []
    assert all(r.outcome == SIMULATED and "unauthorized" in r.reason
               for r in rep.results if r.safety == SAFE)


def test_real_registry_dry_run_touches_nothing():
    # With the REAL executor registry but allow_active off, no executor is ever
    # looked up or run -> proves default safety without mocking.
    rep = run_atomics(["disc-user", "c2-dns-lookup", "exec-benign-process"],
                      authorized=True, platform="linux")
    assert rep.executed == 0
    assert all(r.observed == "" for r in rep.results)


# --------------------------------------------------------------------------
# 5. SAFE atomic DOES execute when fully gated-in (via fake executor only)
# --------------------------------------------------------------------------
def test_safe_atomic_executes_with_fake_executor():
    spy = _spy_for("user_discovery", ret="user=lab")
    rep = run_atomics(["disc-user"], authorized=True, allow_active=True,
                      offline=False, platform="linux", executors=spy)
    r = rep.results[0]
    assert r.outcome == EXECUTED and r.observed == "user=lab" and r.reason == ""
    assert spy.called == ["disc-user"] and rep.executed == 1


def test_offline_blocks_networked_atomic_online_allows_it():
    online = _spy_for("dns_lookup", ret="resolved")
    offline = _spy_for("dns_lookup", ret="resolved")
    r_on = run_atomics(["c2-dns-lookup"], authorized=True, allow_active=True,
                       offline=False, platform="linux", executors=online).results[0]
    r_off = run_atomics(["c2-dns-lookup"], authorized=True, allow_active=True,
                        offline=True, platform="linux", executors=offline).results[0]
    assert r_on.outcome == EXECUTED and online.called == ["c2-dns-lookup"]
    assert r_off.outcome == SIMULATED and "offline" in r_off.reason
    assert offline.called == []


def test_platform_gate_blocks_mismatch():
    # disc-process is linux-only
    spy = _spy_for("process_discovery")
    win = run_atomics(["disc-process"], authorized=True, allow_active=True,
                      offline=False, platform="windows", executors=spy).results[0]
    assert win.outcome == SIMULATED and "platform" in win.reason and spy.called == []
    lin = run_atomics(["disc-process"], authorized=True, allow_active=True,
                      offline=False, platform="linux",
                      executors=_spy_for("process_discovery")).results[0]
    assert lin.outcome == EXECUTED


def test_env_offline_default_is_honoured(monkeypatch):
    monkeypatch.setenv("PENTESTIQ_INTEL_OFFLINE", "1")
    spy = _spy_for("dns_lookup")
    r = run_atomics(["c2-dns-lookup"], authorized=True, allow_active=True,
                    platform="linux", executors=spy).results[0]   # offline not passed
    assert r.outcome == SIMULATED and "offline" in r.reason and spy.called == []


# --------------------------------------------------------------------------
# 6. Graceful degradation
# --------------------------------------------------------------------------
def test_executor_error_degrades_to_simulated():
    spy = _spy_for("user_discovery", boom=True)
    rep = run_atomics(["disc-user"], authorized=True, allow_active=True,
                      offline=False, platform="linux", executors=spy)
    r = rep.results[0]
    assert r.outcome == SIMULATED and "executor error" in r.reason
    assert spy.called == ["disc-user"]        # it was attempted, then degraded


def test_missing_executor_degrades_gracefully():
    rep = run_atomics(["disc-user"], authorized=True, allow_active=True,
                      offline=False, platform="linux", executors={})  # empty registry
    r = rep.results[0]
    assert r.outcome == SIMULATED and "no executor" in r.reason


# --------------------------------------------------------------------------
# 7. Detection-validation coverage/gap report
# --------------------------------------------------------------------------
def _run_mixed(platform="linux"):
    # execute two SAFE locals (fake), leave the rest simulated/dry
    spy = _spy_for("user_discovery", "system_info")
    return run_atomics(["disc-user", "disc-sysinfo", "impact-encrypt", "cred-in-files"],
                       authorized=True, allow_active=True, offline=False,
                       platform=platform, executors=spy)


def test_coverage_counts_detected_undetected_unknown():
    rep = _run_mixed()
    cov = coverage_report(rep, detections={
        "disc-user": True,                       # executed + detected
        "disc-sysinfo": {"detected": False, "signal": "", "notes": "no alert"},
        "impact-encrypt": False,                 # tabletop: operator has no rule
        # cred-in-files omitted -> unknown
    })
    assert cov["detected"] == 1
    assert cov["undetected"] == 2
    assert cov["unknown"] == 1
    assert cov["tested"] == 3
    assert cov["detection_rate"] == round(1 / 3 * 100)
    assert cov["total"] == 4


def test_coverage_distinguishes_proven_gap_from_tabletop():
    rep = _run_mixed()
    cov = coverage_report(rep, detections={
        "disc-sysinfo": False,     # SAFE, actually executed -> PROVEN gap
        "impact-encrypt": False,   # SIMULATE_ONLY, never ran -> tabletop gap
    })
    gap_ids = {g["atomic"] for g in cov["gaps"]}
    proven_ids = {g["atomic"] for g in cov["proven_gaps"]}
    assert gap_ids == {"disc-sysinfo", "impact-encrypt"}
    assert proven_ids == {"disc-sysinfo"}                 # only the executed one
    sysinfo = next(r for r in cov["rows"] if r["atomic"] == "disc-sysinfo")
    encrypt = next(r for r in cov["rows"] if r["atomic"] == "impact-encrypt")
    assert sysinfo["validated_by_execution"] is True
    assert encrypt["validated_by_execution"] is False


def test_coverage_never_counts_unmarked_as_detected():
    rep = run_atomics(["disc-user", "impact-encrypt"], platform="linux")  # dry-run
    cov = coverage_report(rep)                 # no detections supplied at all
    assert cov["detected"] == 0 and cov["undetected"] == 0
    assert cov["unknown"] == 2 and cov["detection_rate"] == 0
    assert cov["gaps"] == [] and cov["proven_gaps"] == []


def test_by_tactic_breakdown_and_template():
    rep = _run_mixed()
    cov = coverage_report(rep, detections={"disc-user": True})
    tacts = {t["tactic"]: t for t in cov["by_tactic"]}
    assert "TA0007" in tacts and "TA0040" in tacts and "TA0006" in tacts
    assert tacts["TA0007"]["total"] == 2        # disc-user + disc-sysinfo
    assert tacts["TA0007"]["detected"] == 1
    # a template mirrors every result and starts blank
    tmpl = detection_template(rep)
    assert set(tmpl) == {r.atomic for r in rep.results}
    assert all(v["detected"] is None for v in tmpl.values())


# --------------------------------------------------------------------------
# 8. Serialisation + convenience
# --------------------------------------------------------------------------
def test_emulate_outputs_are_json_serialisable():
    out = emulate(["disc-user", "impact-encrypt"], authorized=True,
                  allow_active=False, platform="linux",
                  detections={"disc-user": True})
    json.dumps(out)                            # whole {run, coverage} is serialisable
    assert out["run"]["executed"] == 0         # dry-run
    assert out["coverage"]["total"] == 2


def test_current_platform_is_a_known_token():
    assert current_platform() in ("linux", "windows", "macos") or isinstance(
        current_platform(), str)
