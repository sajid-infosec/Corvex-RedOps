from pentestiq.validators.base import HttpClient, HttpResponse
from pentestiq.validators.xss import ReflectedXSSValidator
from pentestiq.validators.sqli import SqliValidator
from pentestiq.validators.engine import ValidationEngine
from pentestiq.models import (
    Asset, AssetType, Finding, Severity, FindingStatus, Confidence,
    ValidationResult, Evidence,
)


class FakeHttpClient(HttpClient):
    def __init__(self, handler):
        self.handler = handler
        self.calls = []
    def get(self, url, params=None):
        self.calls.append((url, params or {}))
        return self.handler(url, params or {})


def _xss_finding():
    a = Asset(type=AssetType.WEB, identifier="http://site/search")
    return Finding(asset=a, title="Reflected XSS", category="CWE-79",
                   severity=Severity.MEDIUM, source_tools=["zap"],
                   evidence=[Evidence(type="http", ref="http://site/search")])


def _sqli_finding():
    a = Asset(type=AssetType.WEB, identifier="http://site/item")
    return Finding(asset=a, title="SQL Injection", category="CWE-89",
                   severity=Severity.HIGH, source_tools=["zap"],
                   evidence=[Evidence(type="http", ref="http://site/item")])


def test_xss_confirmed_when_marker_reflected():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, f"<div>{p.get('cvx','')}</div>", 3.0, url))
    f = _xss_finding()
    outcome = ReflectedXSSValidator().validate(f, http)
    assert outcome.result == ValidationResult.CONFIRMED
    assert "reflected" in outcome.evidence_desc.lower()


def test_xss_unknown_parameter_is_never_dismissed():
    # an imported finding that doesn't name its parameter: a generic probe that isn't
    # reflected proves nothing about the real parameter
    http = FakeHttpClient(lambda url, p: HttpResponse(200, "<div>safe, encoded</div>", 3.0, url))
    outcome = ReflectedXSSValidator().validate(_xss_finding(), http)
    assert outcome.result == ValidationResult.INCONCLUSIVE


def _located(title, category, location):
    a = Asset(type=AssetType.WEB, identifier="http://site")
    return Finding(asset=a, title=title, category=category, severity=Severity.HIGH,
                   source_tools=["corvex-web"], location=location,
                   evidence=[Evidence(type="injection", ref="http://site/search")])


def test_xss_probes_the_reported_parameter():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, f"<p>Results for {p.get('q','')}</p>", 3.0, url,
                                                      {"Content-Type": "text/html"}))
    f = _located("Reflected XSS in parameter 'q'", "A03:2021", "GET http://site/search [q]")
    out = ReflectedXSSValidator().validate(f, http)
    assert out.result == ValidationResult.CONFIRMED
    assert http.calls[0][1].keys() == {"q"} and "parameter 'q'" in out.evidence_desc


def test_xss_dismissed_only_when_its_own_parameter_is_not_reflected():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, "<p>Results for &lt;x&gt;</p>", 3.0, url,
                                                      {"Content-Type": "text/html"}))
    f = _located("Reflected XSS in parameter 'q'", "A03:2021", "GET http://site/search [q]")
    assert ReflectedXSSValidator().validate(f, http).result == ValidationResult.NOT_EXPLOITABLE


def test_xss_reflection_in_json_is_not_exploitable():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, '{"name": "%s"}' % p.get('q', ''), 3.0, url,
                                                      {"content-type": "application/json"}))
    f = _located("Reflected XSS in parameter 'q'", "A03:2021", "GET http://site/api [q]")
    out = ReflectedXSSValidator().validate(f, http)
    assert out.result == ValidationResult.NOT_EXPLOITABLE and "application/json" in out.notes


def test_xss_post_parameter_uses_post_or_stays_inconclusive():
    f = _located("Reflected XSS in parameter 'comment'", "A03:2021", "POST http://site/comment [comment]")
    # a client without POST support can't dismiss it
    assert ReflectedXSSValidator().validate(f, FakeHttpClient(lambda u, p: None)).result == \
        ValidationResult.INCONCLUSIVE

    class PostClient(FakeHttpClient):
        def post(self, url, data=None):
            self.calls.append(("POST " + url, data or {}))
            return HttpResponse(200, f"<p>{(data or {}).get('comment','')}</p>", 3.0, url, {"Content-Type": "text/html"})
    c = PostClient(lambda u, p: None)
    assert ReflectedXSSValidator().validate(f, c).result == ValidationResult.CONFIRMED
    assert c.calls[0][0].startswith("POST ")


def test_sqli_probes_the_reported_parameter_numeric_context():
    rows = {"1": "Lamp 19.5", "1 AND 1=1": "Lamp 19.5", "1 AND 1=2": ""}
    def handler(url, p):
        return HttpResponse(200, "<p>" + rows.get(p.get("id"), "error") + "</p>", 3.0, url)
    f = _located("SQL injection (error-based) in parameter 'id'", "A03:2021", "GET http://site/item [id]")
    out = SqliValidator().validate(f, FakeHttpClient(handler))
    assert out.result == ValidationResult.CONFIRMED and "parameter 'id'" in out.evidence_desc


def test_sqli_confirmed_by_boolean_differential():
    def handler(url, p):
        v = p.get("cvx")
        if v is None or v == "":            # baseline
            return HttpResponse(200, "RESULT" * 20, 3.0, url)
        if "'1'='1" in v:                    # TRUE ~ baseline
            return HttpResponse(200, "RESULT" * 20, 3.0, url)
        return HttpResponse(200, "no rows", 3.0, url)   # FALSE differs
    outcome = SqliValidator().validate(_sqli_finding(), FakeHttpClient(handler))
    assert outcome.result == ValidationResult.CONFIRMED


def test_sqli_inconclusive_when_no_differential():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, "same for everything", 3.0, url))
    outcome = SqliValidator().validate(_sqli_finding(), http)
    assert outcome.result == ValidationResult.INCONCLUSIVE


def test_engine_applies_status_and_evidence():
    http = FakeHttpClient(lambda url, p: HttpResponse(200, f"x{p.get('cvx','')}x", 3.0, url))
    xss = _xss_finding()
    unrelated = Finding(asset=Asset(type=AssetType.WEB, identifier="http://site"),
                        title="Info header", category="CWE-16", severity=Severity.LOW)
    engine = ValidationEngine([ReflectedXSSValidator(), SqliValidator()], http)
    engine.validate([xss, unrelated])
    # xss confirmed -> validated + high confidence + validation evidence appended
    assert xss.status == FindingStatus.VALIDATED
    assert xss.confidence == Confidence.HIGH
    assert xss.validation.attempted and xss.validation.result == ValidationResult.CONFIRMED
    assert any(e.type == "validation" for e in xss.evidence)
    # unrelated finding untouched (no validator applied)
    assert unrelated.validation.attempted is False
    assert unrelated.status == FindingStatus.DETECTED
