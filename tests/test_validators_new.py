"""P2-1a: behaviour tests for the newly added exploit validators.

Covers CSS-injection (and the CWE-79 mis-route fix), open-redirect, XXE, XPath,
LDAP, code-injection, SQLi error-based and the gated time-based SQLi validator,
plus the API engine now running validation. Mock HTTP clients only — no network.
"""
from __future__ import annotations

import pytest

from pentestiq.models import Asset, AssetType, Finding
from pentestiq.models.enums import FindingStatus, ValidationMethod, ValidationResult
from pentestiq.validators.base import HttpClient, HttpResponse
from pentestiq.validators import (
    ValidationEngine, ALL_WEB_VALIDATORS,
    CssInjectionValidator, OpenRedirectValidator, XxeValidator, XPathValidator,
    LdapValidator, CodeInjectionValidator, SqliValidator, SqliTimeValidator,
)
from pentestiq.fuzzing.payloads import OPEN_REDIRECT_MARKER

ASSET = Asset(type=AssetType.WEB, identifier="http://127.0.0.1:8181/")


def finding(title, category, param="q", url="http://127.0.0.1:8181/p"):
    return Finding(asset=ASSET, title=title, category=category,
                   location=f"GET {url}?{param}=1 [{param}]", source_tools=["fuzzing"], rule_id="d")


class Mock(HttpClient):
    """Function-driven mock. Each hook gets the value/body and returns an HttpResponse."""
    def __init__(self, get_fn=None, raw_fn=None, nofollow_fn=None):
        self.get_fn, self.raw_fn, self.nofollow_fn = get_fn, raw_fn, nofollow_fn

    def _resp(self, status, text, headers=None, elapsed=5.0, url="http://127.0.0.1:8181/p"):
        return HttpResponse(status=status, text=text, elapsed_ms=elapsed, url=url, headers=headers or {})

    def get(self, url, params=None):
        val = (params or {}).get("q", "")
        if self.get_fn is None:
            return self._resp(200, "", url=url)
        return self.get_fn(val, url)

    def post(self, url, data=None):
        return self.get(url, data)

    def post_raw(self, url, body, content_type):
        if self.raw_fn is None:
            raise NotImplementedError
        return self.raw_fn(body, content_type, url)

    def request_no_follow(self, method, url, params=None):
        if self.nofollow_fn is None:
            raise NotImplementedError
        return self.nofollow_fn((params or {}).get("q", ""), url)


# ---------------------------------------------------------------- CSS injection
def test_css_injection_confirmed_in_style_block():
    # the validator looks for its marker reflected unescaped inside a <style> block
    def echo(val, url):
        return Mock()._resp(200, f"<html><head><style>{val}</style></head></html>")
    out = CssInjectionValidator().validate(finding("CSS injection (style context)", "CWE-79"), Mock(get_fn=echo))
    assert out.result == ValidationResult.CONFIRMED


def test_css_injection_dismissed_when_not_reflected():
    out = CssInjectionValidator().validate(
        finding("CSS injection (style context)", "CWE-79"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, "<html>no style here</html>")))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


# ---------------------------------------------------------------- open redirect
def test_open_redirect_confirmed_on_location_to_marker_host():
    def nf(val, url):
        if OPEN_REDIRECT_MARKER in val:
            return Mock()._resp(302, "", headers={"Location": f"https://{OPEN_REDIRECT_MARKER}/"})
        return Mock()._resp(200, "")
    out = OpenRedirectValidator().validate(finding("Open redirect", "CWE-601"), Mock(nofollow_fn=nf))
    assert out.result == ValidationResult.CONFIRMED


def test_open_redirect_not_exploitable_when_no_offsite_location():
    out = OpenRedirectValidator().validate(
        finding("Open redirect", "CWE-601"),
        Mock(nofollow_fn=lambda v, u: Mock()._resp(200, "ok")))
    assert out.result == ValidationResult.NOT_EXPLOITABLE


def test_open_redirect_inconclusive_without_no_follow_support():
    out = OpenRedirectValidator().validate(finding("Open redirect", "CWE-601"), Mock())
    assert out.result == ValidationResult.INCONCLUSIVE


# ---------------------------------------------------------------- XXE
def test_xxe_confirmed_on_inband_file_read():
    def raw(body, ctype, url):
        assert "file:///etc/passwd" in body and ctype == "application/xml"
        return Mock()._resp(200, "root:x:0:0:root:/root:/bin/bash\n")
    out = XxeValidator().validate(finding("XML External Entity (XXE)", "CWE-611"), Mock(raw_fn=raw))
    assert out.result == ValidationResult.CONFIRMED


def test_xxe_inconclusive_when_no_file_contents():
    out = XxeValidator().validate(
        finding("XML External Entity (XXE)", "CWE-611"),
        Mock(raw_fn=lambda b, c, u: Mock()._resp(200, "<ok/>")))
    assert out.result == ValidationResult.INCONCLUSIVE   # may be blind — never dismissed


def test_xxe_inconclusive_without_raw_post():
    out = XxeValidator().validate(finding("XML External Entity (XXE)", "CWE-611"), Mock())
    assert out.result == ValidationResult.INCONCLUSIVE


# ---------------------------------------------------------------- XPath
def test_xpath_confirmed_error_based():
    out = XPathValidator().validate(
        finding("XPath injection (error-based)", "CWE-643"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, "Error: XPathException: unclosed token")))
    assert out.result == ValidationResult.CONFIRMED


def test_xpath_confirmed_boolean():
    # baseline + TRUE match (len 3), FALSE diverges (len 10)
    def fn(val, u):
        if "1'='1" in val:
            return Mock()._resp(200, "yes")       # TRUE -> matches baseline
        if "1'='2" in val or '1"="2' in val:
            return Mock()._resp(200, "different!!")  # FALSE -> diverges
        return Mock()._resp(200, "yes")            # baseline
    out = XPathValidator().validate(finding("XPath injection (boolean-blind)", "CWE-643"), Mock(get_fn=fn))
    assert out.result == ValidationResult.CONFIRMED


# ---------------------------------------------------------------- LDAP
def test_ldap_confirmed_error_based():
    out = LdapValidator().validate(
        finding("LDAP injection", "CWE-90"),
        Mock(get_fn=lambda v, u: Mock()._resp(500, "javax.naming.directory.InvalidSearchFilterException")))
    assert out.result == ValidationResult.CONFIRMED


def test_ldap_inconclusive_when_blind():
    out = LdapValidator().validate(
        finding("LDAP injection", "CWE-90"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, "results page")))
    assert out.result == ValidationResult.INCONCLUSIVE   # LDAP is often blind — not dismissed


# ---------------------------------------------------------------- code injection
def test_code_injection_confirmed_on_eval():
    # EL arithmetic ${93*93} must come back as 8649 with the literal absent
    out = CodeInjectionValidator().validate(
        finding("Expression Language / code injection", "CWE-94"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, "result=8649") if v in ("${93*93}", "#{93*93}", "{{93*93}}", "<%= 93*93 %>") else Mock()._resp(200, "")))
    assert out.result == ValidationResult.CONFIRMED


def test_code_injection_confirmed_error_based():
    out = CodeInjectionValidator().validate(
        finding("Server-side code injection (PHP)", "CWE-94"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, "PHP Parse error: syntax error, unexpected T_STRING")))
    assert out.result == ValidationResult.CONFIRMED


def test_code_injection_not_exploitable_when_only_reflected():
    out = CodeInjectionValidator().validate(
        finding("Expression Language / code injection", "CWE-94"),
        Mock(get_fn=lambda v, u: Mock()._resp(200, f"you said {v}")))  # echoes 93*93 literally
    assert out.result == ValidationResult.NOT_EXPLOITABLE


# ---------------------------------------------------------------- SQLi error-based
def test_sqli_error_based_confirmed():
    out = SqliValidator().validate(
        finding("SQL injection (error-based)", "CWE-89"),
        Mock(get_fn=lambda v, u: Mock()._resp(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version") if "'" in v or '"' in v or "\\" in v else Mock()._resp(200, "ok")))
    assert out.result == ValidationResult.CONFIRMED


# ---------------------------------------------------------------- time-based SQLi (active + gated)
def test_sqli_time_confirmed_on_delay():
    def fn(val, u):
        slow = "SLEEP(6)" in val or "pg_sleep(6)" in val or "WAITFOR DELAY '0:0:6'" in val
        return Mock()._resp(200, "x", elapsed=6000.0 if slow else 20.0)
    out = SqliTimeValidator().validate(finding("SQL injection (time-based)", "CWE-89"), Mock(get_fn=fn))
    assert out.result == ValidationResult.CONFIRMED


def test_sqli_time_is_gated_and_marked_intrusive():
    def fn(val, u):
        slow = "SLEEP(6)" in val or "pg_sleep(6)" in val or "WAITFOR DELAY '0:0:6'" in val
        return Mock()._resp(200, "x", elapsed=6000.0 if slow else 20.0)
    f = finding("SQL injection (time-based)", "CWE-89")
    # safe-only engine: the active time validator must NOT run
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], Mock(get_fn=fn), allow_active=False).validate([f])
    assert f.status != FindingStatus.VALIDATED
    # authorized: it runs and is recorded INTRUSIVE
    f2 = finding("SQL injection (time-based)", "CWE-89")
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], Mock(get_fn=fn), allow_active=True).validate([f2])
    assert f2.status == FindingStatus.VALIDATED
    assert f2.validation.method == ValidationMethod.INTRUSIVE


# ---------------------------------------------------------------- API engine validation
def test_api_module_validates_findings():
    """ApiModule.validate now runs the validators on a live-addressed API asset."""
    import logging
    from pentestiq.modules.api import ApiModule
    from pentestiq.core import ModuleContext
    from pentestiq.models import Engagement

    api_asset = Asset(type=AssetType.API, identifier="http://127.0.0.1:8181/openapi.json",
                      metadata={"base_url": "http://127.0.0.1:8181"})
    f = Finding(asset=api_asset, title="Reflected XSS", category="CWE-79",
                location="GET http://127.0.0.1:8181/p?q=1 [q]", source_tools=["api"], rule_id="d")

    echo = Mock(get_fn=lambda v, u: Mock()._resp(200, f"<html>{v}</html>", headers={"Content-Type": "text/html"}))
    ctx = ModuleContext(engagement=Engagement(name="t"), asset=api_asset, config=None,
                        logger=logging.getLogger("test-api"), extra={"http_client": echo})
    ApiModule().validate(ctx, [f])
    assert f.validation.attempted and f.status == FindingStatus.VALIDATED


# ---------------------------------------------------------------- proof + replay (P2-1b)
def test_confirmed_finding_gets_curl_and_transcript_evidence():
    f = finding("Reflected XSS", "CWE-79")
    echo = Mock(get_fn=lambda v, u: Mock()._resp(200, f"<html>{v}</html>",
                                                  headers={"Content-Type": "text/html"}))
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], echo).validate([f])
    assert f.status == FindingStatus.VALIDATED
    types = [e.type for e in f.evidence]
    assert "poc" in types and "transcript" in types
    poc = next(e for e in f.evidence if e.type == "poc")
    assert poc.description.startswith("Safe reproduction (curl): curl -sk")
    assert "q=" in poc.description                      # the tested parameter is in the curl
    tr = next(e for e in f.evidence if e.type == "transcript")
    assert "REQUEST" in tr.description and "RESPONSE" in tr.description


def test_traversal_confirm_includes_safe_impact_evidence():
    f = finding("Path traversal / LFI", "CWE-22")
    fn = lambda v, u: Mock()._resp(200, "root:x:0:0:root:/root:/bin/bash") if "passwd" in v else Mock()._resp(200, "")
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], Mock(get_fn=fn)).validate([f])
    assert f.status == FindingStatus.VALIDATED
    assert any(e.type == "impact" for e in f.evidence)


def test_render_proof_builds_post_curl_with_body():
    from pentestiq.validators.base import Validator, HttpResponse
    r = HttpResponse(status=200, text="ok", elapsed_ms=1.0, url="http://h/x",
                     request={"method": "POST", "url": "http://h/x",
                              "params": {}, "body": "<xml/>", "content_type": "application/xml"})
    curl, transcript = Validator.render_proof(r)
    assert curl.startswith("curl -sk -X POST") and "application/xml" in curl and "<xml/>" in curl
    assert "HTTP 200" in transcript


# ---------------------------------------------------------------- OAST-backed (P2-3)
import re as _re
from pentestiq.oast import OastStore
from pentestiq.oast.client import OastClient
from pentestiq.oast.interaction import Interaction
from pentestiq.validators import SsrfValidator, SsiValidator, XxeValidator, CmdInjectionTimeValidator


def _oast():
    return OastClient(base_url="http://collab.test:9099", store=OastStore())


class OastMock(HttpClient):
    """Records an out-of-band interaction whenever a sent value/body carries an OAST token
    (20 hex chars), simulating the target calling the collaborator back."""
    def __init__(self, store, timing=None):
        self.store, self.timing = store, timing

    def _record(self, text):
        m = _re.search(r"[0-9a-f]{20}", text or "")
        if m:
            self.store.record(Interaction(token=m.group(0), kind="http", source_ip="10.0.0.9"))

    def get(self, url, params=None):
        val = " ".join(str(v) for v in (params or {}).values())
        self._record(val)
        return HttpResponse(status=200, text="", elapsed_ms=(self.timing(val) if self.timing else 5.0),
                            url=url, headers={})

    def post(self, url, data=None):
        return self.get(url, data)

    def post_raw(self, url, body, content_type):
        self._record(body)
        return HttpResponse(status=200, text="", elapsed_ms=5.0, url=url, headers={})


def test_ssrf_confirmed_out_of_band():
    oast = _oast()
    v = SsrfValidator(); v.oast = oast
    out = v.validate(finding("Server-side request forgery (blind)", "CWE-918"),
                     OastMock(oast.store))
    assert out.result == ValidationResult.CONFIRMED and "SSRF" in out.evidence_desc


def test_ssrf_inconclusive_without_collaborator():
    out = SsrfValidator().validate(finding("Server-side request forgery", "CWE-918"), Mock())
    assert out.result == ValidationResult.INCONCLUSIVE


def test_ssi_confirmed_out_of_band_and_is_active():
    oast = _oast()
    v = SsiValidator(); v.oast = oast
    assert v.active is True
    out = v.validate(finding("Server-side includes (SSI) injection", "CWE-97"), OastMock(oast.store))
    assert out.result == ValidationResult.CONFIRMED


def test_blind_cmdi_confirmed_out_of_band_when_timing_flat():
    oast = _oast()
    v = CmdInjectionTimeValidator(); v.oast = oast
    # flat timing (no delay) -> falls through to the OAST callback
    out = v.validate(finding("OS command injection", "CWE-78"),
                     OastMock(oast.store, timing=lambda val: 5.0))
    assert out.result == ValidationResult.CONFIRMED and "out-of-band" in out.evidence_desc.lower()


def test_blind_xxe_confirmed_out_of_band_when_no_inband():
    oast = _oast()
    v = XxeValidator(); v.oast = oast
    out = v.validate(finding("XML External Entity (XXE)", "CWE-611"), OastMock(oast.store))
    assert out.result == ValidationResult.CONFIRMED and "out-of-band" in out.evidence_desc.lower()


def test_engine_propagates_oast_to_validators():
    oast = _oast()
    f = finding("Server-side request forgery", "CWE-918")
    ValidationEngine([v() for v in ALL_WEB_VALIDATORS], OastMock(oast.store), oast=oast).validate([f])
    assert f.status == FindingStatus.VALIDATED


def test_api_module_skips_validation_without_live_address():
    """Spec-only API review (no base URL) must not attempt validation."""
    import logging
    from pentestiq.modules.api import ApiModule
    from pentestiq.core import ModuleContext
    from pentestiq.models import Engagement
    spec_only = Asset(type=AssetType.API, identifier="/path/to/openapi.json")
    f = Finding(asset=spec_only, title="Reflected XSS", category="CWE-79",
                location="GET http://x/p?q=1 [q]", source_tools=["api"], rule_id="d")
    ctx = ModuleContext(engagement=Engagement(name="t"), asset=spec_only, config=None,
                        logger=logging.getLogger("test-api"))
    ApiModule().validate(ctx, [f])
    assert not f.validation.attempted
