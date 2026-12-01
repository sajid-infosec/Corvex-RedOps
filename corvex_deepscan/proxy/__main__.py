"""``python -m corvex_deepscan.proxy`` — capture-proxy process entry point.

Used by the Corvex-RedOps console to run the proxy as a child process:

    python -m corvex_deepscan.proxy --store flows.db --control intercept.db \
        --host 127.0.0.1 --port 8083 [--confdir DIR] [--token T]

The access token can also come from ``CORVEX_DEEPSCAN_PROXY_TOKEN`` so it does
not appear in the process list.
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="corvex-deepscan-proxy")
    p.add_argument("--store", required=True, help="flow store (SQLite) to record into")
    p.add_argument("--control", default=None, help="intercept control store")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8083)
    p.add_argument("--confdir", default=None, help="CA directory (default ~/.corvex-deepscan)")
    p.add_argument("--token", default=None, help="access token (required off loopback)")
    p.add_argument("--upstream-proxy", default=None)
    p.add_argument("--upstream-insecure", action="store_true",
                   help="do not verify upstream TLS certificates (lab targets only)")
    p.add_argument("--upstream-ca", default=None, help="extra CA bundle for upstream TLS")
    p.add_argument("--passthrough", action="append", default=[],
                   help="host glob to tunnel without interception (repeatable)")
    p.add_argument("--record", action="append", default=[],
                   help="only record these host globs (repeatable)")
    p.add_argument("--no-record", action="append", default=[],
                   help="never record these host globs (repeatable)")
    p.add_argument("--rules", default=None, help="JSON file of match & replace rules")
    a = p.parse_args(argv)
    from .server import CaptureProxy, ProxyConfig
    rules = []
    if a.rules:
        with open(a.rules, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
    token = a.token or os.environ.get("CORVEX_DEEPSCAN_PROXY_TOKEN") or None
    try:
        cfg = ProxyConfig(host=a.host, port=a.port, store_path=a.store, confdir=a.confdir,
                          control_path=a.control, auth_token=token,
                          upstream_proxy=a.upstream_proxy, upstream_insecure=a.upstream_insecure,
                          upstream_ca=a.upstream_ca, passthrough=a.passthrough,
                          record_include=a.record, record_exclude=a.no_record, rules=rules)
        proxy = CaptureProxy(cfg)
    except (ValueError, RuntimeError) as exc:
        print(f"capture proxy: {exc}", file=sys.stderr)
        return 2
    print(f"capture proxy listening on {a.host}:{a.port} -> {a.store}", flush=True)
    print(f"CA certificate: {proxy.ca.cert_path} (SHA-256 {proxy.ca.fingerprint_sha256()})",
          flush=True)
    proxy.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
