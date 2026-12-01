"""Corvex-RedOps Deep Scan engine.

Capture → store → passive deep analysis, plus the operator toolkit:

* a native TLS-intercepting capture proxy (``corvex_deepscan.proxy``) with live
  intercept, match & replace and WebSocket capture;
* HAR import, HTTP history search;
* passive analysis: attack surface, site map, parameters, credential inventory,
  auth/session reconstruction and passive security findings (sends nothing);
* Repeater, Intruder and authenticated-session handling (scope-gated);
* credentialed SSH / WinRM host audit.

Core modules use only the standard library; the capture proxy needs
``cryptography``; SSH / WinRM transports need ``paramiko`` / ``pywinrm``.
The operator modules (replay, fuzz, session, infra) are imported lazily so a
core-only build (Community edition) imports cleanly without them.
"""
from __future__ import annotations

from .analysis import deepscan as _deepscan
from .importer import import_har as _import_har
from .models import CapturedRequest, CapturedResponse, Flow
from .proxy import PROXY_INSTALL_HINT, proxy_available, run_proxy
from .store import FlowStore

__version__ = "2.0.0"

_LAZY = {
    "ReplayEngine": ("replay", "ReplayEngine"), "Scope": ("replay", "Scope"),
    "SendOptions": ("replay", "SendOptions"), "EditableRequest": ("replay", "EditableRequest"),
    "OutOfScopeError": ("replay", "OutOfScopeError"),
    "FuzzEngine": ("fuzz", "FuzzEngine"), "FuzzOptions": ("fuzz", "FuzzOptions"),
    "FuzzLimitError": ("fuzz", "FuzzLimitError"), "MarkedRequest": ("fuzz", "MarkedRequest"),
    "PayloadSet": ("fuzz", "PayloadSet"),
    "SessionManager": ("session", "SessionManager"), "SessionConfig": ("session", "SessionConfig"),
    "SessionOptions": ("session", "SessionOptions"),
    "CredentialedScanEngine": ("infra", "CredentialedScanEngine"), "ScanTarget": ("infra", "ScanTarget"),
    "CaptureProxy": ("proxy.server", "CaptureProxy"), "ProxyConfig": ("proxy.server", "ProxyConfig"),
}

__all__ = ["DeepScanEngine", "FlowStore", "Flow", "CapturedRequest", "CapturedResponse",
           "import_har", "run_proxy", "proxy_available", "PROXY_INSTALL_HINT",
           "__version__", *_LAZY]


def __getattr__(name):
    if name in _LAZY:
        import importlib
        mod, attr = _LAZY[name]
        return getattr(importlib.import_module(f".{mod}", __name__), attr)
    raise AttributeError(name)


def import_har(path: str, store: "FlowStore") -> int:
    """Load a HAR capture into ``store``; returns the number of flows imported."""
    return _import_har(path, store)


class DeepScanEngine:
    """Facade over the passive deep-scan pipeline.

    Typical use::

        eng = DeepScanEngine("flows.db")     # or ":memory:"
        eng.import_har("capture.har")        # or capture via the proxy
        report = eng.deep_scan(scope_hosts=["app.example.com"])
        eng.close()
    """

    name = "Attack Surface Deep Scan"
    version = __version__

    def __init__(self, store_path: str = ":memory:"):
        self.store = FlowStore(store_path)

    def import_har(self, path: str) -> int:
        return _import_har(path, self.store)

    def add_flow(self, flow: "Flow") -> int:
        return self.store.save_flow(flow)

    def flow_count(self) -> int:
        return self.store.count()

    def deep_scan(self, scope_hosts=None):
        """Run the passive deep scan over every stored flow (sends nothing)."""
        return _deepscan.run(self.store.iter_flows(), scope_hosts=scope_hosts)

    @staticmethod
    def to_json(report, indent: int = 2) -> str:
        from .report import to_json
        return to_json(report, indent=indent)

    @staticmethod
    def to_html(report) -> str:
        from .report import to_html
        return to_html(report)

    def close(self) -> None:
        self.store.close()
