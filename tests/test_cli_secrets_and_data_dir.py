"""L-10 and L-11: init-tenant keeps secrets off the command line and the screen;
every command takes a data directory.

Baseline (19 Nov): ``corvex init-tenant`` took the password as ``--password``
(visible in the process list) and printed a generated password and the API key
to stdout. ``corvex serve`` had no data-directory option and always used
``./data`` under the folder it was started from.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from typer.testing import CliRunner

from pentestiq.cli import app
from pentestiq.config import AppConfig

import pytest

PW = "a-long-owner-passphrase-1"


def _plain(text: str) -> str:
    """Help output without colour codes (CI forces colour, which splits words)."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


@pytest.fixture(autouse=True)
def _restore_data_dir_env(monkeypatch):
    # --data-dir sets CORVEX_DATA_DIR in this process; record it so it is put back
    monkeypatch.setenv("CORVEX_DATA_DIR", "unused")
    monkeypatch.delenv("CORVEX_DATA_DIR")


def _secret_file(data_dir: Path) -> Path:
    files = list(data_dir.glob("credentials-*.txt"))
    assert len(files) == 1, files
    return files[0]


def test_generated_secrets_go_to_a_private_file_not_the_screen(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CORVEX_TENANT_PASSWORD", raising=False)
    r = CliRunner().invoke(app, ["--data-dir", str(tmp_path / "d"), "init-tenant", "--username", "own1"])
    assert r.exit_code == 0, r.output
    f = _secret_file(tmp_path / "d")
    text = f.read_text()
    pw = next(l.split(": ", 1)[1] for l in text.splitlines() if l.startswith("owner password: "))
    key = next(l.split(": ", 1)[1] for l in text.splitlines() if l.startswith("API key: "))
    assert pw not in _plain(r.output) and key not in _plain(r.output)
    assert f.name in "".join(_plain(r.output).split())      # (the path may wrap)
    if os.name == "posix":
        assert stat.S_IMODE(f.stat().st_mode) == 0o600


def test_password_from_stdin_or_the_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORVEX_EDITION", "premium")
    r = CliRunner().invoke(app, ["--data-dir", "d1", "init-tenant", "--username", "own2", "--password-stdin"],
                           input=PW + "\n")
    assert r.exit_code == 0 and "the password you entered" in _plain(r.output)
    assert "owner password:" not in _secret_file(tmp_path / "d1").read_text()
    monkeypatch.setenv("CORVEX_TENANT_PASSWORD", PW)
    r = CliRunner().invoke(app, ["--data-dir", "d2", "init-tenant", "--username", "own3"])
    assert r.exit_code == 0 and "the password you entered" in _plain(r.output)
    # empty standard input is an error, not a silent generated password
    monkeypatch.delenv("CORVEX_TENANT_PASSWORD")
    r = CliRunner().invoke(app, ["--data-dir", "d3", "init-tenant", "--password-stdin"], input="\n")
    assert r.exit_code == 1 and "No password on standard input" in _plain(r.output)


def test_password_option_still_works_but_warns_and_is_hidden(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["init-tenant", "--username", "own4", "--password", PW])
    assert r.exit_code == 0 and "visible to other users" in _plain(r.output)
    help_text = _plain(CliRunner().invoke(app, ["init-tenant", "--help"]).output)
    assert "--password-stdin" in help_text
    assert "--password " not in help_text.replace("--password-stdin", "")


def test_show_secrets_prints_them(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CORVEX_TENANT_PASSWORD", raising=False)
    r = CliRunner().invoke(app, ["init-tenant", "--username", "own5", "--show-secrets"])
    assert r.exit_code == 0 and "Owner login: own5 / " in _plain(r.output) and "API key" in _plain(r.output)
    assert not list((tmp_path / "data").glob("credentials-*.txt"))


def test_data_dir_option_is_absolute_for_every_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CORVEX_DATA_DIR", raising=False)
    CliRunner().invoke(app, ["--data-dir", "rel/data", "version"])
    assert os.environ["CORVEX_DATA_DIR"] == str(tmp_path / "rel" / "data")
    assert AppConfig().data_dir == str(tmp_path / "rel" / "data")
    assert "--data-dir" in _plain(CliRunner().invoke(app, ["--help"]).output)
