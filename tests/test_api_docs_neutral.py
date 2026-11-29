"""The public API description (/openapi.json, /docs, /redoc) names no bundled third-party tool.

Route paths and operation ids are functional identifiers and are left alone; the summaries
and descriptions are what a reader of the API docs sees, so they must stay tool-neutral.
QA 29 Nov 2026 found route docstrings naming the bundled scanners.
"""
import re

from pentestiq.api.app import create_app

NAMES = ["Nessus", "Nuclei", "nuclei", "MobSF", "Frida", "Prowler", "Trivy", "kube-bench", "ZAP",
         "Burp", "Nmap", "nmap", "Gitleaks", "Semgrep", "semgrep", "BloodHound", "SharpHound",
         "impacket", "WPScan", "wpscan", "Ollama", "Checkov", "tfsec", "subfinder", "sqlmap",
         "Metasploit", "Nikto", "Grype", "Syft", "trufflehog", "Gitleaks", "Acunetix", "Tenable", "Qualys"]
PATTERN = re.compile(r"(?<![\w/])(?:" + "|".join(re.escape(n) for n in NAMES) + r")(?![\w/])")


def test_api_summaries_and_descriptions_name_no_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("CORVEX_DATA_DIR", str(tmp_path))
    spec = create_app().openapi()
    hits = []
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            for key in ("summary", "description"):
                m = PATTERN.search(op.get(key) or "")
                if m:
                    hits.append(f"{method.upper()} {path} {key}: {m.group(0)}")
    assert not hits, "tool names in the API docs:\n" + "\n".join(hits)
