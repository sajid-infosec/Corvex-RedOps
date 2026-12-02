"""API keys: new keys start with "cvx_"; keys issued as "ptiq_" keep working (Sajid, 2 Dec)."""
from __future__ import annotations

from pentestiq.auth.models import Role
from pentestiq.auth.service import AuthService, hash_api_key
from pentestiq.storage import SqliteAuthStore


def _auth(tmp_path):
    auth = AuthService(SqliteAuthStore(str(tmp_path / "k.db")), secret_key="s", session_ttl=3600)
    tenant = auth.register("Acme", "owner", "a-long-password-1")[0].tenant_id
    return auth, tenant


def test_new_keys_use_the_corvex_prefix(tmp_path):
    auth, tenant = _auth(tmp_path)
    key, _ = auth.create_api_key(tenant, "ci", Role.MEMBER)
    assert key.startswith("cvx_") and len(key) > 40
    assert auth.resolve_api_key(key).tenant_id == tenant


def test_keys_issued_with_the_old_prefix_still_work(tmp_path):
    auth, tenant = _auth(tmp_path)
    legacy = "ptiq_" + "A" * 43
    auth.store.create_api_key(tenant, "old", hash_api_key(legacy), Role.VIEWER)
    p = auth.resolve_api_key(legacy)
    assert p is not None and p.tenant_id == tenant and p.role is Role.VIEWER
    assert auth.resolve_api_key("cvx_" + "A" * 43) is None
