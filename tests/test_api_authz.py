"""Tests for identity-driven API authorization-abuse testing — BOLA + BFLA.

OWASP API1:2023 (BOLA / CWE-639) and API5:2023 (BFLA / CWE-862). Every probe is
mocked (no live HTTP). Contexts are built through ``build_context`` so the
identities/endpoints/allow_active plumbing from ``asset.metadata`` is exercised
end-to-end, exactly as the API module feeds it in production.
"""
from pentestiq.models import Asset, AssetType, Severity, Confidence
from pentestiq.checks.base import HttpClient, Response
from pentestiq.checks.engine import build_context, ALL_CHECKS, CheckEngine
from pentestiq.checks.api_authz import ApiAuthzAbuseCheck
from pentestiq.checks.authz_checks import BolaIdorCheck


# --------------------------------------------------------------------------- helpers
class FakeHttp(HttpClient):
    """handler(method, url, headers) -> Response. Records every call (with headers)."""
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, headers=None, data=None):
        self.calls.append((method, url, dict(headers or {})))
        return self.handler(method, url, headers or {})


def _resp(status=200, text="", headers=None):
    return Response(status=status, headers={k.lower(): v for k, v in (headers or {}).items()},
                    text=text, elapsed_ms=1.0, url="http://target/")


_ALICE = {"name": "alice", "headers": {"Authorization": "Bearer alice"}, "object_ids": ["A-1"]}
_BOB = {"name": "bob", "headers": {"Authorization": "Bearer bob"}, "object_ids": ["B-9"]}

_OBJ = ["http://target/api/orders/{id}"]
_PRIV = ["http://target/api/admin/users"]


def _ctx(http, meta):
    meta = dict(meta)
    meta.setdefault("base_url", "http://target")
    asset = Asset(type=AssetType.WEB, identifier="http://target", metadata=meta)
    return build_context(asset, http=http)


def _oid(url):
    return url.rstrip("/").split("/")[-1]


# ======================================================================= BOLA (1)
def test_bola_cross_identity_read_flags_and_names_both_identities():
    """B requests A's id and receives A's object -> BOLA, naming attacker and owner."""
    def handler(method, url, headers):
        auth = headers.get("Authorization", "")
        oid = _oid(url)
        if not auth:                                   # anonymous refused -> object is NOT public
            return _resp(401, '{"error":"auth required"}')
        if oid == "A-1":                               # VULN: any authenticated caller gets alice's object
            return _resp(200, '{"id":"A-1","owner":"alice","balance":100}')
        if oid == "B-9":
            return _resp(200, '{"id":"B-9","owner":"bob","balance":50}')
        return _resp(404, '{"error":"not found"}')

    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ, "allow_active": True}
    findings = ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta))

    bola = [f for f in findings if f.category == "API1:2023"]
    assert bola, f"expected a BOLA finding, got {[f.title for f in findings]}"
    f = bola[0]
    assert "alice" in f.title and "bob" in f.title       # both identities named
    assert f.severity == Severity.HIGH and f.confidence == Confidence.HIGH
    assert "CWE-639" in f.references
    assert f.evidence, "finding must carry evidence of which identity read whose object"


def test_bola_passes_when_victim_object_is_forbidden():
    """B is correctly denied A's id (403) -> no finding."""
    def handler(method, url, headers):
        auth = headers.get("Authorization", "")
        oid = _oid(url)
        if not auth:
            return _resp(401)
        if auth.endswith("alice") and oid == "A-1":
            return _resp(200, '{"id":"A-1","owner":"alice"}')
        if auth.endswith("bob") and oid == "B-9":
            return _resp(200, '{"id":"B-9","owner":"bob"}')
        return _resp(403, '{"error":"forbidden"}')       # cross-identity access denied

    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ, "allow_active": True}
    assert ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta)) == []


def test_bola_no_false_positive_when_server_ignores_id_and_returns_callers_own_record():
    """The gap this module closes: an endpoint that ignores the path id and always
    returns the *caller's own* record must NOT be reported as BOLA. (The older
    BolaIdorCheck, which only checks for 2xx+data, would mis-flag this.)"""
    def handler(method, url, headers):
        auth = headers.get("Authorization", "")
        if not auth:
            return _resp(401)
        if auth.endswith("alice"):                        # id ignored -> caller's own record
            return _resp(200, '{"me":"alice","balance":100}')
        if auth.endswith("bob"):
            return _resp(200, '{"me":"bob","balance":50}')
        return _resp(401)

    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ, "allow_active": True}
    ctx = _ctx(FakeHttp(handler), meta)
    assert ApiAuthzAbuseCheck().run(ctx) == []
    # contrast: the signature-free check cannot tell and raises a false positive here
    assert BolaIdorCheck().run(_ctx(FakeHttp(handler), meta)) != []


def test_bola_no_finding_for_public_object():
    """An object any unauthenticated client can read is an unauth exposure, not
    one user reaching another user's object."""
    def handler(method, url, headers):
        oid = _oid(url)                                   # no auth check at all -> public
        if oid == "A-1":
            return _resp(200, '{"id":"A-1","owner":"alice"}')
        if oid == "B-9":
            return _resp(200, '{"id":"B-9","owner":"bob"}')
        return _resp(404)

    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ, "allow_active": True}
    assert ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta)) == []


# ======================================================================= BFLA (2)
def test_bfla_flags_low_priv_reaching_admin_function_high_confidence_when_other_denied():
    def handler(method, url, headers):
        auth = headers.get("Authorization", "")
        if url.endswith("/api/admin/users"):
            if auth.endswith("alice"):                    # alice reaches the admin function
                return _resp(200, '[{"id":1,"email":"x@x","role":"admin"}]')
            return _resp(403, '{"error":"forbidden"}')    # bob correctly denied
        return _resp(404)

    meta = {"identities": [_ALICE, _BOB], "privileged_endpoints": _PRIV, "allow_active": True}
    findings = ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta))

    bfla = [f for f in findings if f.category == "API5:2023"]
    assert bfla, f"expected a BFLA finding, got {[f.title for f in findings]}"
    f = bfla[0]
    assert "alice" in f.title and "/api/admin/users" in f.title
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH              # another identity was denied -> authz is enforced
    assert "CWE-862" in f.references


def test_bfla_medium_confidence_when_all_identities_reach_it():
    def handler(method, url, headers):
        if url.endswith("/api/admin/users"):
            return _resp(200, '[{"id":1,"role":"admin"}]')  # every identity reaches it
        return _resp(404)

    meta = {"identities": [_ALICE, _BOB], "privileged_endpoints": _PRIV, "allow_active": True}
    bfla = [f for f in ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta)) if f.category == "API5:2023"]
    assert bfla and bfla[0].confidence == Confidence.MEDIUM


def test_bfla_passes_when_privileged_function_is_guarded():
    def handler(method, url, headers):
        return _resp(403, '{"error":"forbidden"}')      # denied for everyone
    meta = {"identities": [_ALICE, _BOB], "privileged_endpoints": _PRIV, "allow_active": True}
    assert ApiAuthzAbuseCheck().run(_ctx(FakeHttp(handler), meta)) == []


# ======================================================================= gates (3,4)
def test_skipped_and_no_finding_with_only_one_identity():
    """<2 identities -> inconclusive, never a false finding (API #1/#5 need identity context)."""
    def handler(method, url, headers):
        return _resp(200, '{"id":"A-1","owner":"alice"}')   # would look reachable
    meta = {"identities": [_ALICE], "object_endpoints": _OBJ,
            "privileged_endpoints": _PRIV, "allow_active": True}
    ctx = _ctx(FakeHttp(handler), meta)
    assert ApiAuthzAbuseCheck().applicable(ctx) is False
    assert ApiAuthzAbuseCheck().run(ctx) == []           # defensive: no finding even if called directly


def test_does_not_run_when_allow_active_false():
    """Authenticated cross-identity probing is active -> off unless allow_active."""
    def handler(method, url, headers):
        return _resp(200, '[{"id":1,"role":"admin"}]')   # would otherwise flag BFLA
    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ,
            "privileged_endpoints": _PRIV}               # allow_active defaults False
    ctx = _ctx(FakeHttp(handler), meta)
    assert ctx.allow_active is False
    assert ApiAuthzAbuseCheck().applicable(ctx) is False
    http = FakeHttp(handler)
    assert ApiAuthzAbuseCheck().run(_ctx(http, meta)) == []
    assert http.calls == []                              # not a single request was sent


# ======================================================================= safety + wiring
def test_credentials_never_sent_off_host():
    """A privileged endpoint on another host is never probed with the identity's creds."""
    def handler(method, url, headers):
        return _resp(200, '[{"id":1,"role":"admin"}]')
    meta = {"identities": [_ALICE, _BOB],
            "privileged_endpoints": ["http://evil.example/api/admin"], "allow_active": True}
    http = FakeHttp(handler)
    findings = ApiAuthzAbuseCheck().run(_ctx(http, meta))
    assert findings == []
    assert not any("evil.example" in url for _, url, _ in http.calls)


def test_registered_in_engine_and_runs_via_checkengine():
    assert ApiAuthzAbuseCheck in ALL_CHECKS
    # full engine: vulnerable BOLA + BFLA, driven only by metadata
    def handler(method, url, headers):
        auth = headers.get("Authorization", "")
        if url.endswith("/api/admin/users"):
            return _resp(200, '[{"id":1,"role":"admin"}]') if auth.endswith("alice") else _resp(403)
        oid = _oid(url)
        if not auth:
            return _resp(401)
        if oid == "A-1":
            return _resp(200, '{"id":"A-1","owner":"alice"}')
        if oid == "B-9":
            return _resp(200, '{"id":"B-9","owner":"bob"}')
        return _resp(404)

    meta = {"identities": [_ALICE, _BOB], "object_endpoints": _OBJ,
            "privileged_endpoints": _PRIV, "allow_active": True}
    findings = CheckEngine([ApiAuthzAbuseCheck]).run(_ctx(FakeHttp(handler), meta))
    cats = {f.category for f in findings}
    assert "API1:2023" in cats and "API5:2023" in cats
