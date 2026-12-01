"""Deep Scan 2.0 engine inside Corvex-RedOps: native proxy, passive analysis,
finding mapping. Added by corvex_deepscan's integration/apply.py."""
from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from corvex_deepscan import DeepScanEngine, __version__, proxy_available
from corvex_deepscan.models import CapturedRequest, CapturedResponse, Flow
from corvex_deepscan.proxy.server import CaptureProxy, ProxyConfig
from corvex_deepscan.store import FlowStore
from pentestiq.deepscan import deepscan_to_findings


def test_engine_version_and_native_proxy_available():
    assert __version__.startswith("2.") and proxy_available()


def _flow(url, sbody, sh=()):
    host = url.split("/")[2]
    req = CapturedRequest(method="GET", url=url, scheme="https", host=host, port=443,
                          path="/" + url.split("/", 3)[3] if url.count("/") > 2 else "/")
    resp = CapturedResponse(status_code=200, headers=[("Content-Type", "text/html")] + list(sh),
                            body=sbody, mime="text/html")
    return Flow(request=req, response=resp)


def test_passive_findings_map_with_cwe_references():
    eng = DeepScanEngine()
    eng.add_flow(_flow("https://app.test/", "<p>hi</p>", [("Set-Cookie", "sessionid=abcdef0123456789abcd")]))
    report = eng.deep_scan(scope_hosts=["app.test"]).to_dict()
    eng.close()
    findings = deepscan_to_findings(report, engagement_id="E1")
    csp = [f for f in findings if "Content-Security-Policy" in f.title]
    assert csp and any(r.startswith("CWE-") for r in csp[0].references)
    assert all(f.source_tools == ["deepscan"] for f in findings)


class _H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html>native proxy</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_native_capture_proxy_records_traffic(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    store = FlowStore(str(tmp_path / "flows.db"))
    p = CaptureProxy(ProxyConfig(port=0, confdir=str(tmp_path / "ca")), store=store)
    port = p.start_in_thread()
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", f"http://127.0.0.1:{srv.server_address[1]}/x")
        assert c.getresponse().read() == b"<html>native proxy</html>"
        c.close()
        for _ in range(50):
            if store.count():
                break
            time.sleep(0.05)
        f = next(store.iter_flows())
        assert f.request.path == "/x" and "native proxy" in f.response.body
        assert (tmp_path / "ca" / "corvex-ca.pem").exists()
    finally:
        p.stop_thread()
        srv.shutdown()
