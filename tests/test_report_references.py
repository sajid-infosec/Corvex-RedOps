"""Report references: only real web addresses and CWE/CVE ids become links (3 Dec 2026).

Sample reports on the website linked "CWE-522" as a relative address, which 404s, and any
reference text from an import (including a javascript: URL) would have become a link."""
from pentestiq.reporting.report import _ref


def test_web_addresses_link_as_they_are():
    assert _ref("https://owasp.org/x") == '<a href="https://owasp.org/x" rel="noopener noreferrer">https://owasp.org/x</a>'


def test_cwe_and_cve_ids_link_to_their_public_records():
    assert 'href="https://cwe.mitre.org/data/definitions/522.html"' in _ref("CWE-522")
    assert 'href="https://www.cve.org/CVERecord?id=CVE-2023-4966"' in _ref("cve-2023-4966")


def test_anything_else_is_text():
    assert _ref("javascript:alert(1)") == "javascript:alert(1)"
    assert _ref("CWE-522 and more") == "CWE-522 and more"
    assert _ref("<b>x</b>") == "&lt;b&gt;x&lt;/b&gt;"
    assert "<a" not in _ref("../../etc/passwd")


def test_the_html_report_uses_it():
    import inspect
    from pentestiq.reporting import report
    src = inspect.getsource(report)
    assert 'href="{_e(r)}"' not in src and "_ref(r)" in src
