"""Native capture proxy (TLS interception, recording, live intercept).

Import-safe: importing this package opens no files and binds no port. The proxy
needs only the standard library plus ``cryptography`` (already a Corvex-RedOps
core dependency) — no external proxy binary.
"""
from __future__ import annotations

from . import ca  # noqa: F401

try:  # the live-intercept control store ships with the Premium edition only
    from .control import InterceptStore, intercept_store_path  # noqa: F401
except ImportError:  # Community edition: recording proxy
    InterceptStore = None
    intercept_store_path = None

#: shown wherever the capture proxy cannot start for lack of a dependency.
PROXY_INSTALL_HINT = "pip install cryptography"


def proxy_available() -> bool:
    """True when the native capture proxy can run in this environment."""
    return ca.available()


def run_proxy(store_path: str, host: str = "127.0.0.1", port: int = 8083,
              confdir: str | None = None, control_path: str | None = None,
              auth_token: str | None = None, **kw) -> None:
    """Run the capture proxy until interrupted (blocks)."""
    from .server import run_proxy as _run
    _run(store_path=store_path, host=host, port=port, confdir=confdir,
         control_path=control_path, auth_token=auth_token, **kw)


def __getattr__(name):
    if name in ("CaptureProxy", "ProxyConfig"):
        from . import server
        return getattr(server, name)
    raise AttributeError(name)


__all__ = ["ca", "run_proxy", "proxy_available", "PROXY_INSTALL_HINT",
           "InterceptStore", "intercept_store_path", "CaptureProxy", "ProxyConfig"]
