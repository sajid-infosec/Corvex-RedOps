"""L-6: third-party tool names stay out of errors and the importer list.

Baseline (19 Nov): 503 messages said "Trivy is not installed…" / "Semgrep is not
installed…", and the import format list showed "Nessus / Tenable", "Nuclei",
"OWASP ZAP", "Trivy", "Semgrep", "Prowler", "kube-bench". Engine failures also
named the tool. This test reads the code, so a new message that names a tool
fails here. Functional identifiers stay (importer ids such as ``nmap`` passed as
``importer=``, binary invocations, configuration keys).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from pentestiq.ingest import list_importers

ROOT = Path(__file__).resolve().parents[1] / "pentestiq"
TOOLS = ["Ollama", "Nmap", "Nuclei", "ZAP", "Burp", "WPScan", "MobSF", "Semgrep", "Trivy", "Prowler",
         "kube-bench", "BloodHound", "SharpHound", "mitmproxy", "Playwright", "Metasploit", "searchsploit", "Nessus",
         "Tenable", "Qualys", "Acunetix", "OpenVAS", "Lynis", "nipper", "Frida", "Snyk", "Shodan",
         "trufflehog", "Gitleaks", "apktool", "jadx", "subfinder"]
NAMED = re.compile(r"(?<![\w./-])(?:" + "|".join(re.escape(n) for n in TOOLS) + r")(?![\w-])", re.I)
MESSAGE_ARGS = ("error", "detail", "message", "note", "reason")


def test_import_format_labels_name_no_tool():
    labels = {i["name"]: i["format"] for i in list_importers()}
    assert labels, "no importers registered"
    assert {k: v for k, v in labels.items() if NAMED.search(v)} == {}


def _messages():
    """String constants in HTTPException(...) calls and in error=/detail=/... keywords."""
    for path in ROOT.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            nodes = []
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "HTTPException":
                nodes = node.args[1:] + [k.value for k in node.keywords if k.arg == "detail"]
            elif isinstance(node, ast.keyword) and node.arg in MESSAGE_ARGS:
                nodes = [node.value]
            for n in nodes:
                for c in ast.walk(n):
                    if isinstance(c, ast.Constant) and isinstance(c.value, str):
                        yield f"{path.relative_to(ROOT.parent)}:{c.lineno}", c.value


def test_error_messages_name_no_tool():
    hits = [f"{where}: {text[:80]!r}" for where, text in _messages() if NAMED.search(text)]
    assert hits == []


def test_upload_refusals_name_no_tool():
    """L-6 for N3: the recogniser's sentences go straight to the operator (an upload's 422, a
    run note), so every string in it except docstrings is checked."""
    tree = ast.parse((ROOT / "integrations" / "recognize.py").read_text(encoding="utf-8"))
    docs = {ast.get_docstring(n, clean=False) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))}
    texts = [c.value for c in ast.walk(tree) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
    assert [t for t in texts if t not in docs and NAMED.search(t)] == []
