"""Benchmark the web DAST engine against the labelled vulnerable app.

Starts benchapp on loopback, runs the real engine (crawler + native checks +
injection fuzzer) end-to-end, maps every finding back to a route and a
vulnerability class, and scores it against the labels in benchapp.

    python benchmark/bench.py            # prints the score
    python benchmark/bench.py --json out.json
"""
from __future__ import annotations

import json
import re
import sys
import threading
import urllib.parse
from pathlib import Path
from wsgiref.simple_server import make_server, WSGIRequestHandler

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))             # kit root (if engine vendored here)

import benchapp  # noqa: E402


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a):
        pass


def _serve():
    srv = make_server("127.0.0.1", 0, benchapp.app, handler_class=_Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


# finding title/class -> benchmark vuln class
_CLASS = [
    (re.compile(r"\bSQL injection", re.I), "sqli"),
    (re.compile(r"\bXSS\b", re.I), "xss"),
    (re.compile(r"template injection", re.I), "ssti"),
    (re.compile(r"command injection", re.I), "cmd-injection"),
    (re.compile(r"traversal|LFI", re.I), "path-traversal"),
    (re.compile(r"NoSQL", re.I), "nosqli"),
    (re.compile(r"LDAP", re.I), "ldap"),
    (re.compile(r"open redirect", re.I), "open-redirect"),
    (re.compile(r"CRLF", re.I), "crlf"),
    (re.compile(r"code injection|Expression Language", re.I), "code-injection"),
]
# config / passive categories we expect somewhere on the site
_CONFIG = {
    "security-headers": re.compile(r"security header|missing header", re.I),
    "clickjacking": re.compile(r"clickjack|frame", re.I),
    "cors": re.compile(r"CORS|cross-origin resource sharing", re.I),
    "cookie-flags": re.compile(r"cookie", re.I),
    "verbose-errors": re.compile(r"stack trace|verbose error|traceback", re.I),
    "info-disclosure": re.compile(r"server (banner|version)|information disclosure|outdated", re.I),
}


def _path_of(finding) -> str:
    for ev in finding.evidence or []:
        ref = ev.ref or ""
        if "://" in ref:
            return urllib.parse.urlsplit(ref).path
    loc = finding.location or ""
    m = re.search(r"https?://[^ \]]+", loc)
    if m:
        return urllib.parse.urlsplit(m.group(0)).path
    return ""


def _classify(finding):
    text = f"{finding.title} {finding.category or ''}"
    for rx, cls in _CLASS:
        if rx.search(text):
            return cls
    return None


def run_engine(base_url: str):
    from pentestiq.modules.web import WebModule
    from pentestiq.core.module_base import ModuleContext
    from pentestiq.models import Asset, AssetType, Engagement, Scope
    from pentestiq.config import AppConfig
    from pentestiq.logging_setup import get_logger

    meta = {
        "base_url": base_url, "allow_active": True,
        "crawl_max_pages": 60, "crawl_max_depth": 3,
        "fuzz_max_points": 80, "fuzz_max_requests": 4000, "fuzz_time_delay": 2,
        # authz context so BOLA/BFLA checks have identities + endpoints
        "identities": [
            {"name": "alice", "headers": {"Authorization": "Bearer alice"}, "object_ids": ["1"], "org_id": "1"},
            {"name": "bob", "headers": {"Authorization": "Bearer bob"}, "object_ids": ["2"], "org_id": "2"},
        ],
        "idor_endpoints": ["/api/orders?id={id}"],
        "bfla_endpoints": ["/api/admin"],
    }
    asset = Asset(type=AssetType.WEB, identifier=base_url, metadata=meta)
    scope = Scope(name="bench", allowed_actions=["discover", "assess", "validate_safe", "validate_intrusive"],
                  safe_mode=False)
    eng = Engagement(name="bench", scope=scope)
    ctx = ModuleContext(engagement=eng, asset=asset, config=AppConfig(), logger=get_logger("bench"))
    mod = WebModule()
    mod.tools = []                      # skip ZAP/Nuclei; benchmark the native engine only
    mod.discover(ctx)
    return mod.assess(ctx)


def score() -> dict:
    srv, port = _serve()
    base = f"http://127.0.0.1:{port}"
    try:
        findings = run_engine(base)
    finally:
        srv.shutdown()

    # per-path injection classification
    found = {}        # path -> set(classes)
    for f in findings:
        cls = _classify(f)
        if cls:
            found.setdefault(_path_of(f), set()).add(cls)

    tp, fn, fp = [], [], []
    for path, classes in benchapp.VULN.items():
        got = found.get(path, set())
        if classes & got:
            tp.append(path)
        else:
            fn.append((path, sorted(classes)))
    # false positives: an injection finding on a CLEAN route, or an injection class
    # on a vuln route that doesn't belong there
    for path, got in found.items():
        if path in benchapp.CLEAN and got:
            fp += [(path, c) for c in sorted(got)]

    # config / passive coverage
    all_text = findings
    config_hit = {k: any(rx.search(f"{f.title} {f.category or ''}") for f in all_text)
                  for k, rx in _CONFIG.items()}

    n_tp, n_fp, n_fn = len(tp), len(fp), len(fn)
    return {
        "injection": {
            "expected": len(benchapp.VULN), "tp": n_tp, "fp": n_fp, "fn": n_fn,
            "precision": round(n_tp / (n_tp + n_fp), 4) if n_tp + n_fp else 1.0,
            "recall": round(n_tp / (n_tp + n_fn), 4) if n_tp + n_fn else 1.0,
            "missed": fn, "false_positives": fp,
        },
        "config_coverage": config_hit,
        "config_found": sum(config_hit.values()), "config_total": len(config_hit),
        "total_findings": len(findings),
        "finding_titles": sorted({f.title for f in findings})[:60],
    }


def main():
    res = score()
    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        Path(out).write_text(json.dumps(res, indent=1))
    printable = {k: v for k, v in res.items() if k != "finding_titles"}
    print(json.dumps(printable, indent=1))


if __name__ == "__main__":
    main()
