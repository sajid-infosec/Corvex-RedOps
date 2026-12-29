"""Discovery/EASM depth additions (P2-12 Discovery):

  (1) expanded subdomain-takeover service signatures, and
  (2) wildcard-DNS detection that de-noises DNS-permutation results.

All pure logic is tested with no network; the probe-path wiring is exercised
with an injected HTTP client / resolver. The suite's conftest forces
PENTESTIQ_INTEL_OFFLINE=1, so online paths pass offline=False explicitly and the
offline paths assert that no DNS is attempted.
"""
from __future__ import annotations

import json

import pytest

from pentestiq.checks.base import Response
from pentestiq.discovery import (discover, match_takeover, takeover_finding,
                                 resolve_permutations, detect_wildcard)
from pentestiq.discovery.takeover import _TAKEOVER_SIGNATURES
from pentestiq.models.enums import Severity, Confidence


# ======================================================= (1) expanded signatures
# Each fixture is a crafted *unclaimed-resource* page for one newly-added service,
# paired with the CNAME into that service's zone and the GENERIC label it must map
# to. Vendor names appear only as detection data (CNAME zone / the target's own
# response text) — never as the user-facing label.

# body-decisive: the distinctive unclaimed page fires on its own (CNAME confirms
# but is not required)
_DECISIVE = [
    ("x.domains.tumblr.com",
     "<h1>Whatever you were looking for doesn't currently exist at this address.</h1>", "blog host"),
    ("x.ghost.io", "The thing you were looking for is no longer here, or never was", "blog host"),
    ("x.helpscoutdocs.com", "No settings were found for this company: acme", "support desk"),
    ("sub.custom.intercom.help", "This page is reserved for artistic dogs.", "support desk"),
    ("x.uservoice.com", "This UserVoice subdomain is currently available!", "feedback portal"),
    ("x.canny.io", "There is no such company. Did you enter the right URL?", "feedback portal"),
    ("x.readme.io", "Project doesnt exist... yet!", "docs host"),
    ("x.launchrock.com", "It looks like you may have taken a wrong turn somewhere.", "landing-page host"),
    ("x.cargocollective.com",
     "If you're moving your domain away from Cargo you must make this configuration through your registrar",
     "landing-page host"),
]

# cname-required: a short/generic fingerprint fires ONLY when the CNAME agrees
_CNAME_REQUIRED = [
    ("x.surge.sh", "project not found", "static-site host"),
    ("x.bitbucket.io", "Repository not found", "static-site host"),
    ("x.helpjuice.com", "We could not find what you're looking for.", "support desk"),
    ("x.gitbook.io", "Domain not found", "docs host"),
    ("x.wufoo.com", "Profile not found", "form/survey service"),
    ("x.applytojob.com", "acme is not a registered subdomain", "recruiting portal"),
    ("cname.short.io", "This domain is not configured", "link-shortener service"),
    ("x.createsend.com", "Trying to access your account?", "email-marketing service"),
]


@pytest.mark.parametrize("cname, body, label", _DECISIVE)
def test_new_signatures_body_decisive_fire(cname, body, label):
    # the distinctive unclaimed page is decisive even without a CNAME ...
    assert match_takeover("", body) == label
    # ... and the CNAME confirmation keeps the same label
    assert match_takeover(cname, body) == label


@pytest.mark.parametrize("cname, body, label", _CNAME_REQUIRED)
def test_new_signatures_require_cname_agreement(cname, body, label):
    # the generic fingerprint alone is NOT enough (low-false-positive by design)
    assert match_takeover("", body) is None
    assert match_takeover("www.example.com", body) is None       # unrelated CNAME
    # only when the CNAME points into the service zone does it fire
    assert match_takeover(cname, body) == label


@pytest.mark.parametrize("cname, body, label", _DECISIVE + _CNAME_REQUIRED)
def test_new_signatures_silent_on_claimed_site(cname, body, label):
    # a normal, served page on the SAME service zone must NOT fire (no takeover of
    # a live, claimed site) — proves the signatures key on the unclaimed page only
    assert match_takeover(cname, "<title>Acme Corp — Home</title><h1>Welcome</h1>") is None


def test_new_signature_finding_severity_and_cname_confidence():
    # reuses the existing finding/model + confidence contract: CNAME-confirmed =>
    # CRITICAL/HIGH, body-only => HIGH/MEDIUM (same as the pre-existing signatures)
    confirmed = takeover_finding("feedback.example.com", "feedback portal", cname="x.uservoice.com")
    assert confirmed.severity == Severity.CRITICAL and confirmed.confidence == Confidence.HIGH
    unconfirmed = takeover_finding("feedback.example.com", "feedback portal")
    assert unconfirmed.severity == Severity.HIGH and unconfirmed.confidence == Confidence.MEDIUM


# vendor tokens that must never appear on a user-facing service LABEL
_VENDOR_TOKENS = (
    "amazon", "aws", "s3", "github", "heroku", "fastly", "azure", "zendesk",
    "pantheon", "unbounce", "cloudfront", "tumblr", "ghost", "helpscout",
    "intercom", "helpjuice", "uservoice", "canny", "readme", "gitbook",
    "launchrock", "cargo", "wufoo", "applytojob", "short.io", "createsend",
    "surge", "bitbucket",
)


def test_all_signature_labels_are_anonymized():
    # every label the table can emit is a generic service category, never a product
    for sig in _TAKEOVER_SIGNATURES:
        low = sig.label.lower()
        assert not any(tok in low for tok in _VENDOR_TOKENS), sig.label
    # and the finding built from a new label leaks no product name either
    f = takeover_finding("h.example.com", "feedback portal", cname="x.uservoice.com")
    for text in (f.title, f.remediation, f.category):
        assert not any(tok in text.lower() for tok in _VENDOR_TOKENS), text


# ==================================================== (2) wildcard-DNS detection
def test_detect_wildcard_positive_returns_answer_set():
    # a zone that answers EVERY label (incl. random probes) is a wildcard
    out = detect_wildcard("example.com", resolver=lambda h: ["9.9.9.9"], offline=False)
    assert out == frozenset({"9.9.9.9"})


def test_detect_wildcard_negative_when_a_random_label_does_not_resolve():
    # only a real host resolves; random probe labels do not -> no wildcard
    def resolver(h):
        return ["1.2.3.4"] if h == "api.example.com" else []
    assert detect_wildcard("example.com", resolver=resolver, offline=False) == frozenset()


def test_detect_wildcard_offline_does_no_dns():
    calls = []
    out = detect_wildcard("example.com",
                          resolver=lambda h: calls.append(h) or ["9.9.9.9"], offline=True)
    assert out == frozenset() and calls == []


def test_detect_wildcard_degrades_on_resolver_error_and_empty_base():
    def boom(h):
        raise RuntimeError("dns down")
    assert detect_wildcard("example.com", resolver=boom, offline=False) == frozenset()
    assert detect_wildcard("", resolver=lambda h: ["9.9.9.9"], offline=False) == frozenset()


def test_resolve_permutations_suppresses_wildcard_noise():
    wild = frozenset({"9.9.9.9"})

    def resolver(h):
        if h == "real.example.com":
            return ["8.8.8.8"]            # distinct address -> a genuine host
        return ["9.9.9.9"]               # everything else: the wildcard answer

    cands = ["dev.example.com", "real.example.com", "stage.example.com"]
    out = resolve_permutations(cands, resolver=resolver, offline=False, wildcard_ips=wild)
    assert sorted(h.host for h in out) == ["real.example.com"]   # noise dropped, distinct kept


def test_resolve_permutations_keeps_host_with_address_beyond_wildcard():
    # a host answering the wildcard IP *plus* a distinct one is still real
    wild = frozenset({"9.9.9.9"})

    def resolver(h):
        return ["8.8.8.8", "9.9.9.9"] if h == "mix.example.com" else ["9.9.9.9"]

    out = resolve_permutations(["mix.example.com", "noise.example.com"],
                               resolver=resolver, offline=False, wildcard_ips=wild)
    assert sorted(h.host for h in out) == ["mix.example.com"]


def test_resolve_permutations_no_wildcard_keeps_all_live_hosts():
    # without a wildcard set the behaviour is unchanged (no suppression)
    def resolver(h):
        return ["9.9.9.9"] if h in ("dev.example.com", "real.example.com") else []

    out = resolve_permutations(["dev.example.com", "real.example.com", "dead.example.com"],
                               resolver=resolver, offline=False, wildcard_ips=None)
    assert sorted(h.host for h in out) == ["dev.example.com", "real.example.com"]


# ----- discover() end-to-end wiring --------------------------------------------
def _resp(status=200, body=""):
    return Response(status=status, headers={}, text=body, elapsed_ms=1, url="u")


class RouteHttp:
    def __init__(self, routes):
        self.routes = routes

    def get(self, url, headers=None):
        for frag, resp in self.routes.items():
            if frag in url:
                return resp
        return _resp(0, "")


def _crtsh(names):
    return _resp(200, json.dumps([{"name_value": "\n".join(names)}]))


def test_discover_permute_denoised_by_wildcard():
    http = RouteHttp({"crt.sh": _crtsh(["api.example.com"]), "certspotter": _resp(200, "[]")})
    # wildcard zone: EVERY label resolves to the same IP (root, api, every
    # permutation candidate, and the random wildcard probes)
    res = discover("example.com", http_client=http, use_subfinder=False, probe=False,
                   resolver=lambda h: ["9.9.9.9"], permute=True, offline=False)
    assert res.stats["wildcard_dns"] is True
    assert "permutation" not in res.sources_used                 # all guesses were noise
    assert all(h.sources != ["permutation"] for h in res.hosts)


def test_discover_permute_non_wildcard_still_finds_real_host():
    http = RouteHttp({"crt.sh": _crtsh(["api.example.com"]), "certspotter": _resp(200, "[]")})

    def resolver(h):
        # root + api + a real permuted host resolve; random wildcard probes do NOT
        return ["1.2.3.4"] if h in ("example.com", "api.example.com", "admin.example.com") else []

    res = discover("example.com", http_client=http, use_subfinder=False, probe=False,
                   resolver=resolver, permute=True, offline=False)
    assert res.stats["wildcard_dns"] is False
    hosts = {h.host: h for h in res.hosts}
    assert "admin.example.com" in hosts and hosts["admin.example.com"].sources == ["permutation"]
    assert "permutation" in res.sources_used


# ======================================================= graceful / malformed
def test_depth_inputs_degrade_gracefully():
    # match_takeover tolerates empty / signature-free input without firing
    assert match_takeover("x.ghost.io", "") is None
    assert match_takeover("", "ordinary page text with no unclaimed-resource signature") is None
    # wildcard + permutation resolution never raise on a throwing resolver
    assert detect_wildcard("example.com",
                           resolver=lambda h: (_ for _ in ()).throw(ValueError("boom")),
                           offline=False) == frozenset()
    assert resolve_permutations(["a.example.com"], resolver=lambda h: 1 / 0,
                                offline=False, wildcard_ips={"9.9.9.9"}) == []
    assert resolve_permutations([], resolver=lambda h: ["1.2.3.4"], offline=False) == []
