"""`corvex deepscan-capture`: listening beyond loopback needs the access token."""
from __future__ import annotations

from typer.testing import CliRunner

from pentestiq.cli import app


def test_capture_off_loopback_without_token_exits_cleanly(tmp_path, monkeypatch):
    monkeypatch.delenv("CORVEX_DEEPSCAN_PROXY_TOKEN", raising=False)
    r = CliRunner().invoke(app, ["deepscan-capture", "--host", "0.0.0.0", "--port", "0",
                                 "--store", str(tmp_path / "f.db"), "--confdir", str(tmp_path / "ca")])
    assert r.exit_code == 1
    assert r.exception is None or isinstance(r.exception, SystemExit)   # no traceback
    assert "CORVEX_DEEPSCAN_PROXY_TOKEN" in r.output


def test_capture_passes_the_token_to_the_proxy(tmp_path, monkeypatch):
    seen = {}

    def fake_run_proxy(**kw):
        seen.update(kw)
    monkeypatch.setenv("CORVEX_DEEPSCAN_PROXY_TOKEN", "a-long-random-token")
    monkeypatch.setattr("corvex_deepscan.proxy.run_proxy", fake_run_proxy)
    r = CliRunner().invoke(app, ["deepscan-capture", "--host", "0.0.0.0", "--port", "0",
                                 "--store", str(tmp_path / "f.db"), "--confdir", str(tmp_path / "ca")])
    assert r.exit_code == 0, r.output
    assert seen["auth_token"] == "a-long-random-token" and seen["host"] == "0.0.0.0"
    assert "a-long-random-token" not in r.output
