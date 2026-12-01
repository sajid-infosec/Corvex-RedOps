"""Compatibility module for code written against the 1.x capture backend.

Deep Scan 2.0 captures with its own native proxy (``proxy.server``); there is no
addon to load into an external proxy any more. This module keeps the old import
path working and is side-effect free: importing it opens no files and binds no
port.
"""
from __future__ import annotations

from . import PROXY_INSTALL_HINT, proxy_available, run_proxy  # noqa: F401

__all__ = ["PROXY_INSTALL_HINT", "proxy_available", "run_proxy"]
