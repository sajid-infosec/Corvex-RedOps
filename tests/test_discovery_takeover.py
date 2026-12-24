"""Subdomain-takeover detection + DNS-permutation enumeration (P2-12 Discovery).

Pure logic is tested without any network; the probe-path wiring is exercised with
an injected HTTP client / resolver. The suite's conftest forces
PENTESTIQ_INTEL_OFFLINE=1, so online paths pass offline=False explicitly and the
offline paths assert that no DNS is attempted.
"""
from __future__ import annotations

import json

import pytest

from pentestiq.checks.base import Response
from pentestiq.discovery import (discover, run_discovery, match_takeover,
                                 takeover_finding, takeover_findings,
                                 permutations, resolve_permutations)
from pentestiq.discovery.takeover import SOURCE_TOOL, TAKEOVER_CATEGORY
from pentestiq.models import Finding
from pentestiq.models.enums import Severity, Confidence, AssetType
from pentestiq.reporting.model import engine_label

# ---- vendor tokens that must never appear on a user-facing LABEL / string ----
_VENDOR_TOKENS = ("amazon", "aws", "s3", "github", "heroku", "fastly", "azure",
                  "zendesk", "pantheon", "cloudfront")


# =============================================================== match_takeover
@pytest.mark.parametrize("cname, body, expect", [
    ("d1.s3.amazonaws.com", "<Code>NoSuchBucket</Code> The specified bucket does not exist", "object storage"),
    ("u.github.io", "<p>There isn't a GitHub Pages site here.</p>", "static-site host"),
    ("app.herokudns.com", "<html><body>No such app</body></html>", "PaaS app"),
    ("x.fastly.net", "Fastly error: unknown domain: foo.example.com", "CDN"),
    ("s.azurewebsites.net", "<h1>404 Web Site not found.</h1>", "cloud web app"),
])
def test_match_takeover_detects_known_services(cname, body, expect):
    assert match_takeover(cname, body) == expect


def test_match_takeover_is_case_insensitive():
    assert match_takeover("d.s3.amazonaws.com", "...NOSUCHBUCKET...") == "object storage"


def test_match_takeover_claimed_site_returns_none():
    # a normal, served page — no unclaimed-resource signature
    assert match_takeover("www.example.com", "<title>Acme Corp — Home</title><h1>Welcome</h1>") is None


def test_match_takeover_empty_inputs_return_none():
    assert match_takeover("", "") is None
    assert match_takeover(None, None) is None  # type: ignore[arg-type]


def test_match_takeover_is_pure_body_wins_without_cname():
    # the distinctive unclaimed page is decisive even when no CNAME is available
    assert match_takeover("", "<Code>NoSuchBucket</Code>") == "object storage"


def test_match_takeover_weak_fingerprint_requires_cname_agreement():
    generic = "The requested URL was not found on this server"
    assert match_takeover("", generic) is None                       # body alone: not enough
    assert match_takeover("www.example.com", generic) is None        # unrelated CNAME: not enough
    assert match_takeover("site.pantheonsite.io", generic) == "landing-page host"  # CNAME agrees


def test_match_takeover_dangling_cname_empty_body():
    # a CNAME into object storage that serves nothing is itself suspicious
    assert match_takeover("gone.s3.amazonaws.com", "") == "object storage"
    # but a CNAME into a service with no "silent-dangle" rule needs a body
    assert match_takeover("x.fastly.net", "") is None


# ============================================================ takeover_finding
def test_takeover_finding_reuses_finding_model_and_severity():
    confirmed = takeover_finding("assets.example.com", "object storage", cname="d1.s3.amazonaws.com")
    assert isinstance(confirmed, Finding)
    assert confirmed.severity == Severity.CRITICAL and confirmed.confidence == Confidence.HIGH
    assert confirmed.asset.type == AssetType.WEB and confirmed.asset.identifier == "assets.example.com"
    assert confirmed.category == TAKEOVER_CATEGORY and confirmed.location == "assets.example.com"
    assert confirmed.source_tools == [SOURCE_TOOL]
    assert any("owasp" in r.lower() for r in confirmed.references)

    # no CNAME confirmation -> still reported, but HIGH / medium confidence
    unconfirmed = takeover_finding("assets.example.com", "object storage")
    assert unconfirmed.severity == Severity.HIGH and unconfirmed.confidence == Confidence.MEDIUM


def test_takeover_finding_user_facing_strings_are_anonymized():
    f = takeover_finding("assets.example.com", "object storage", cname="d1.s3.amazonaws.com")
    # the generic LABEL + title + remediation must not leak a vendor/product name
    for text in (f.title, f.remediation, f.category):
        low = text.lower()
        assert not any(tok in low for tok in _VENDOR_TOKENS), text
    # the source-tool key maps to a neutral engine label (never a product name)
    label = engine_label(SOURCE_TOOL)
    assert not any(tok in label.lower() for tok in _VENDOR_TOKENS)
    assert label == "Automated scanning engine"


def test_takeover_findings_from_hosts():
    class H:
        def __init__(self, host, takeover=None, cname=None):
            self.host, self.takeover, self.cname = host, takeover, cname
    hosts = [H("a.example.com", "object storage", "d.s3.amazonaws.com"),
             H("b.example.com", None), H("c.example.com", "CDN", None)]
    out = takeover_findings(hosts)
    assert [f.location for f in out] == ["a.example.com", "c.example.com"]
    assert out[0].severity == Severity.CRITICAL and out[1].severity == Severity.HIGH


# ================================================= takeover wiring in discover()
def _resp(status=200, body="", server=None):
    headers = {"server": server} if server else {}
    return Response(status=status, headers=headers, text=body, elapsed_ms=1, url="u")


class RouteHttp:
    """Minimal routed client: first matching substring wins; records calls."""
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, headers=None):
        self.calls.append(url)
        for frag, resp in self.routes.items():
            if frag in url:
                return resp
        return _resp(0, "")


def _crtsh(names):
    return _resp(200, json.dumps([{"name_value": "\n".join(names)}]))


def test_discover_emits_takeover_finding_with_cname_confirmation():
    http = RouteHttp({"crt.sh": _crtsh(["assets.example.com"]),
                      "certspotter": _resp(200, "[]"),
                      "https://assets.example.com": _resp(200, "<Code>NoSuchBucket</Code> The specified bucket does not exist")})
    res = discover("example.com", http_client=http, use_subfinder=False,
                   resolver=lambda h: ["1.2.3.4"],
                   cname_resolver=lambda h: "d1.s3.amazonaws.com",
                   offline=False)
    host = [h for h in res.hosts if h.host == "assets.example.com"][0]
    assert host.alive_http and host.takeover == "object storage"
    assert host.cname == "d1.s3.amazonaws.com"
    assert res.stats["takeovers"] == 1
    findings = takeover_findings(res.hosts)
    assert len(findings) == 1 and findings[0].severity == Severity.CRITICAL


def test_discover_takeover_graceful_offline_no_dns_body_only():
    """Offline: no CNAME DNS is attempted, yet a distinctive body still detects a
    takeover (unconfirmed → HIGH)."""
    cname_calls = []
    http = RouteHttp({"crt.sh": _crtsh(["assets.example.com"]),
                      "certspotter": _resp(200, "[]"),
                      "https://assets.example.com": _resp(200, "<Code>NoSuchBucket</Code>")})
    res = discover("example.com", http_client=http, use_subfinder=False,
                   resolver=lambda h: ["1.2.3.4"],
                   cname_resolver=lambda h: cname_calls.append(h) or "d1.s3.amazonaws.com",
                   offline=True)
    host = [h for h in res.hosts if h.host == "assets.example.com"][0]
    assert cname_calls == []                      # no DNS when offline
    assert host.takeover == "object storage" and host.cname is None
    assert takeover_findings(res.hosts)[0].severity == Severity.HIGH


def test_discover_no_takeover_on_claimed_site():
    http = RouteHttp({"crt.sh": _crtsh(["www.example.com"]),
                      "certspotter": _resp(200, "[]"),
                      "https://www.example.com": _resp(200, "<title>Home</title>", server="nginx")})
    res = discover("example.com", http_client=http, use_subfinder=False,
                   resolver=lambda h: ["1.2.3.4"],
                   cname_resolver=lambda h: None, offline=False)
    assert res.stats["takeovers"] == 0
    assert all(h.takeover is None for h in res.hosts)


def test_run_discovery_surfaces_takeover_findings():
    http = RouteHttp({"crt.sh": _crtsh(["cdn.example.com"]),
                      "certspotter": _resp(200, "[]"),
                      "https://cdn.example.com": _resp(200, "Fastly error: unknown domain: cdn.example.com")})
    summ = run_discovery(None, "t", "example.com", http_client=http, use_subfinder=False,
                         resolver=lambda h: ["1.2.3.4"])   # offline (conftest) -> body-only still fires
    assert summ["stats"]["takeovers"] == 1
    assert len(summ["findings"]) == 1
    f = summ["findings"][0]
    assert f["category"] == TAKEOVER_CATEGORY and f["location"] == "cdn.example.com"
    assert f["severity"] == "high"                 # unconfirmed offline


# ==================================================================== permutations
_KNOWN = ["www.example.com", "api.example.com", "dev.api.example.com",
          "web2.example.com", "example.com"]


def test_permutations_generation_is_bounded_deduped_sorted():
    out = permutations(_KNOWN, "example.com")
    assert out == sorted(set(out))                 # deduped + deterministic order
    assert len(out) == len(set(out)) and len(out) < 500
    assert all(c.endswith(".example.com") for c in out)
    assert all(".." not in c and not c.startswith(".") for c in out)


def test_permutations_cover_word_label_and_numeric_variants():
    out = set(permutations(_KNOWN, "example.com"))
    assert "admin.example.com" in out              # bare word
    assert "dev-api.example.com" in out            # env word + known label (dash)
    assert "api-dev.example.com" in out            # known label + env word (dash)
    assert "api1.example.com" in out and "api-1.example.com" in out and "api01.example.com" in out
    assert "web3.example.com" in out               # numeric bump of "web2"


def test_permutations_excludes_known_and_respects_limit_and_empty():
    out = permutations(_KNOWN, "example.com")
    for known in _KNOWN:
        assert known not in out                    # never re-propose a known host
    assert len(permutations(_KNOWN, "example.com", limit=7)) == 7
    assert permutations(_KNOWN, "") == []          # no base -> nothing
    assert permutations([], "example.com")         # word list alone still yields candidates


# ============================================================ resolve_permutations
def test_resolve_permutations_offline_does_no_dns():
    calls = []
    out = resolve_permutations(["dev.example.com"],
                               resolver=lambda h: calls.append(h) or ["1.2.3.4"],
                               offline=True)
    assert out == [] and calls == []               # offline -> empty, no resolution


def test_resolve_permutations_returns_only_new_live_hosts():
    def resolver(h):
        if h == "boom.example.com":
            raise RuntimeError("dns blew up")       # must degrade, not crash
        return ["1.2.3.4"] if h in ("dev.example.com", "stage.example.com") else []
    cands = ["dev.example.com", "dead.example.com", "boom.example.com",
             "stage.example.com", "www.example.com"]
    out = resolve_permutations(cands, resolver=resolver, offline=False,
                               known=["www.example.com"])
    hosts = sorted(h.host for h in out)
    assert hosts == ["dev.example.com", "stage.example.com"]   # live, new, error-skipped
    assert all(h.resolved and h.sources == ["permutation"] for h in out)


# ====================================================== permutation wiring opt-in
def test_discover_permute_opt_in_appends_live_hosts():
    http = RouteHttp({"crt.sh": _crtsh(["api.example.com"]), "certspotter": _resp(200, "[]")})

    def resolver(h):
        # root + api resolve; among permutations only "admin.example.com" is live
        return ["1.2.3.4"] if h in ("example.com", "api.example.com", "admin.example.com") else []

    res = discover("example.com", http_client=http, use_subfinder=False, probe=False,
                   resolver=resolver, permute=True, offline=False)
    hosts = {h.host: h for h in res.hosts}
    assert "admin.example.com" in hosts and hosts["admin.example.com"].sources == ["permutation"]
    assert "permutation" in res.sources_used


def test_discover_permute_noop_when_offline():
    http = RouteHttp({"crt.sh": _crtsh(["api.example.com"]), "certspotter": _resp(200, "[]")})
    res = discover("example.com", http_client=http, use_subfinder=False, probe=False,
                   resolver=lambda h: ["1.2.3.4"], permute=True, offline=True)
    assert "permutation" not in res.sources_used
    assert all(h.sources != ["permutation"] for h in res.hosts)
