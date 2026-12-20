"""API-security engine benchmark — score the new JWT key-injection and SSRF
body-field detections against a labelled loopback API (vuln + secure twin).

Coverage (recall) = labelled classes detected on the vulnerable API.
False positives = any of these classes firing against the secure twin.
No external tools, no network beyond loopback.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import apibench_corpus as C
from pentestiq.checks import build_context
from pentestiq.checks.jwt_analyzer import JwtSecurityCheck
from pentestiq.checks.oast_checks import BlindSsrfCheck
from pentestiq.models import Asset, AssetType

_CLASS = [
    (r"own verification key: .*\(jwk header", "jwt-jwk-passive"),
    (r"own verification key: .*\(jku header", "jwt-jku-passive"),
    (r"own verification key: .*\(x5u header", "jwt-x5u-passive"),
    (r"'kid' header contains injection", "jwt-kid-injection"),
    (r"ACCEPTS a self-signed embedded-JWK token", "jwt-jwk-active"),
    (r"Blind SSRF confirmed.*JSON body field", "ssrf-body-field"),
]
_EXPECTED = {c for _, c in _CLASS}


def classify(title):
    for rx, cls in _CLASS:
        if re.search(rx, title, re.I):
            return cls
    return None


def _ctx(base, identities, meta_jwt, oast):
    meta = {
        "base_url": base,
        "identities": identities,
        "jwt": meta_jwt,
        "jwt_probe_url": "/me",
        "post_url_endpoints": ["/import"],
        "allow_active": True,
    }
    asset = Asset(type=AssetType.API, identifier=base, metadata=meta)
    return build_context(asset, oast=oast)


def _run_checks(ctx):
    findings = list(JwtSecurityCheck().run(ctx)) + list(BlindSsrfCheck().run(ctx))
    classes = {classify(f.title) for f in findings}
    classes.discard(None)
    return classes, findings


def run():
    oast = C.OastStub()
    vsrv, vbase = C.serve(vulnerable=True)
    ssrv, sbase = C.serve(vulnerable=False)
    try:
        vcov, _ = _run_checks(_ctx(vbase, C.VULN_IDENTITIES, C.VULN_META_JWT, oast))
        sfp, _ = _run_checks(_ctx(sbase, C.CLEAN_IDENTITIES, C.CLEAN_META_JWT, oast))
    finally:
        vsrv.shutdown(); ssrv.shutdown(); oast.shutdown()
    covered = vcov & _EXPECTED
    fps = sorted(sfp & _EXPECTED)
    return {
        "coverage": {"expected_classes": len(_EXPECTED),
                     "covered": len(covered),
                     "missed": sorted(_EXPECTED - covered)},
        "recall": round(len(covered) / len(_EXPECTED), 4),
        "fp_count": len(fps),
        "false_positives": fps,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=1))
