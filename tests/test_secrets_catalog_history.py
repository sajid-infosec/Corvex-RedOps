"""Secrets P2-5b-1: expanded detector catalog + git-history scanning.

Existing detector/FP behaviour is covered by test_secrets.py; here we verify the
new cloud/SaaS provider detectors and the git-history walk (which finds secrets
committed then removed from the working tree). All offline, no verification."""
from __future__ import annotations

import os
import secrets as _secrets
import string
import subprocess

import pytest

from pentestiq.secrets import scan_line, scan_secrets, scan_git_history, RULES


def _rand(n: int, alpha: str = string.ascii_letters + string.digits) -> str:
    return "".join(_secrets.choice(alpha) for _ in range(n))


def _b64(n: int) -> str:
    return "".join(_secrets.choice(string.ascii_letters + string.digits + "+/") for _ in range(n))


def _ids(text: str) -> set[str]:
    return {r.id for r, _ in scan_line(text, allow_unquoted=True)}


# --------------------------------------------------------------------------- #
# expanded catalog
# --------------------------------------------------------------------------- #
def test_catalog_grew():
    ids = {r.id for r in RULES}
    for rid in ("gcp-service-account", "google-oauth-secret", "azure-storage-key",
                "azure-client-secret", "openai-key", "slack-app-token", "pypi-token",
                "dockerhub-pat", "huggingface-token", "digitalocean-token",
                "mailgun-key", "telegram-bot-token"):
        assert rid in ids, rid
    assert len(RULES) >= 34


def test_new_provider_detectors_fire():
    cases = {
        "gcp-service-account": f'  "private_key_id": "{_rand(40, "0123456789abcdef")}",',
        "google-oauth-secret": f'GOCSPX-{_rand(28)}',
        "azure-storage-key":   f'AccountKey={_b64(86)}==',
        "openai-key":          f'sk-proj-{_rand(20)}T3BlbkFJ{_rand(20)}',
        "slack-app-token":     f'xapp-1-ABCDEFGHIJ-1234567890123-{_rand(44)}',
        "pypi-token":          f'pypi-AgEIcHlwaS{_rand(55)}',
        "dockerhub-pat":       f'dckr_pat_{_rand(24)}',
        "huggingface-token":   f'hf_{_rand(36)}',
        "digitalocean-token":  f'dop_v1_{_rand(64, "0123456789abcdef")}',
        "mailgun-key":         f'key-{_rand(32, "0123456789abcdef")}',
        "telegram-bot-token":  f'123456789:AA{_rand(33)}',
    }
    for want, text in cases.items():
        assert want in _ids(text), f"{want} did not fire on {text!r}"


def test_azure_client_secret_requires_key_name_anchor():
    # anchored on the key name so it doesn't fire on arbitrary 34-40 char strings
    assert "azure-client-secret" in _ids(f'client_secret = "{_rand(38)}"')
    assert "azure-client-secret" not in _ids(f'some_random_value = "{_rand(38)}"')


def test_new_detectors_keep_fp_discipline():
    # example/placeholder values are still filtered on the new rules
    assert "openai-key" not in _ids("sk-proj-YOUR_OPENAI_KEY_HERET3BlbkFJplaceholdervalue")
    assert "dockerhub-pat" not in _ids("dckr_pat_xxxxxxxxxxxxxxxxxxxx")   # long run


# --------------------------------------------------------------------------- #
# git-history scanning
# --------------------------------------------------------------------------- #
def _git(d, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    return subprocess.run(["git", "-C", str(d), *args], env=env,
                          capture_output=True, text=True)


def _git_available() -> bool:
    try:
        return subprocess.run(["git", "--version"], capture_output=True).returncode == 0
    except Exception:
        return False


requires_git = pytest.mark.skipif(not _git_available(), reason="git not installed")


@requires_git
def test_history_finds_removed_secret(tmp_path):
    tok = "ghp_" + _rand(36)
    (tmp_path / "config.env").write_text(f"API_TOKEN={tok}\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "add secret")
    (tmp_path / "config.env").write_text("API_TOKEN=${API_TOKEN}\n")      # removed
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "remove secret")

    r = scan_secrets(str(tmp_path), history=True)
    assert r.history_scanned and r.history_error is None
    hist = [f for f in r.findings if f.location.startswith("git:")]
    tree = [f for f in r.findings if not f.location.startswith("git:")]
    assert len(tree) == 0                       # nothing in the working tree now
    assert len(hist) == 1                        # but recoverable from history
    assert "git history" in hist[0].title
    assert (hist[0].asset.metadata or {}).get("git_commit")


@requires_git
def test_history_does_not_duplicate_tree_secret(tmp_path):
    tok = "ghp_" + _rand(36)
    (tmp_path / "app.env").write_text(f"T={tok}\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "add")

    r = scan_secrets(str(tmp_path), history=True)
    tree = [f for f in r.findings if not f.location.startswith("git:")]
    hist = [f for f in r.findings if f.location.startswith("git:")]
    assert len(tree) == 1
    assert len(hist) == 0                        # still present in the tree — not re-reported


@requires_git
def test_history_standalone_redacts(tmp_path):
    tok = "AKIA" + _rand(16, string.ascii_uppercase + string.digits)
    (tmp_path / "creds").write_text(f"aws_key={tok}\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "add")
    r = scan_git_history(str(tmp_path))
    assert r.history_scanned
    assert r.findings
    # the raw secret must never appear in the finding
    blob = " ".join(f.evidence[0].description for f in r.findings)
    assert tok not in blob


def test_history_on_non_repo_is_graceful(tmp_path):
    (tmp_path / "x.txt").write_text("nothing here\n")
    r = scan_secrets(str(tmp_path), history=True)
    assert r.history_scanned is False
    assert r.history_error == "not a git repository"
    # the tree scan itself still succeeded
    assert r.error is None


def test_history_flag_off_by_default(tmp_path):
    (tmp_path / "x.txt").write_text("nothing here\n")
    r = scan_secrets(str(tmp_path))
    assert r.history_scanned is False and r.history_error is None
