"""Deep auth/authz tests: JWT attacks, BFLA, auth bypass — offline."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Severity
from engines.evidence import HTTPResponse
from authctx.context import AuthContext
from authz import jwt_attacks as J
from authz.jwt_attacks import JWTAttacker
from authz.bfla import BFLATester
from authz.auth_bypass import AuthBypassTester


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


# ---- JWT crypto ------------------------------------------------------------

def test_sign_and_decode_roundtrip():
    tok = J.sign_hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "user"}, "secret")
    h, p, sig = J.decode(tok)
    assert h["alg"] == "HS256" and p["role"] == "user" and sig


def test_brute_secret_finds_weak_key():
    tok = J.sign_hs256({"alg": "HS256"}, {"sub": "1"}, "password")
    assert J.brute_secret(tok) == "password"
    strong = J.sign_hs256({"alg": "HS256"}, {"sub": "1"}, "a-very-long-unguessable-key-99")
    assert J.brute_secret(strong) is None


def test_forge_none_and_claims():
    tok = J.sign_hs256({"alg": "HS256"}, {"sub": "1", "role": "user"}, "password")
    none_t = J.forge_none(tok, {"role": "admin"})
    h, p, sig = J.decode(none_t)
    assert h["alg"] == "none" and p["role"] == "admin" and sig == ""
    forged = J.forge_claims_hs256(tok, "password", {"role": "admin"})
    assert J.brute_secret(forged) == "password" and J.decode(forged)[1]["role"] == "admin"


def test_alg_confusion_and_kid():
    tok = J.sign_hs256({"alg": "HS256"}, {"sub": "1"}, "x")
    conf = J.alg_confusion_hs256(tok, "-----PUBLIC KEY-----")
    assert J.decode(conf)[0]["alg"] == "HS256"
    kids = J.kid_injection_tokens(tok)
    assert any(kid == "/dev/null" for kid, _ in kids)


class JWTApp:
    """Vulnerable: accepts alg:none and the weak secret 'password'."""
    def send(self, req):
        auth = req.headers.get("Authorization", "").replace("Bearer ", "")
        try:
            h, p, sig = J.decode(auth)
        except Exception:
            return HTTPResponse(401, {}, "bad")
        if h.get("alg") == "none":
            return HTTPResponse(200, {}, "welcome " + str(p.get("role")))
        if h.get("alg") == "HS256" and J.brute_secret(auth) == "password":
            return HTTPResponse(200, {}, "welcome")
        return HTTPResponse(401, {}, "no")


def test_jwt_attacker_detects_none_and_weak_secret():
    tok = J.sign_hs256({"alg": "HS256"}, {"sub": "1", "role": "user"}, "password")
    issues = JWTAttacker(_eng(), JWTApp()).test("https://app.target.test/api/me", tok)
    techniques = {i["technique"] for i in issues}
    assert "alg-none" in techniques and "weak-secret" in techniques


# ---- BFLA ------------------------------------------------------------------

def _ctx():
    c = AuthContext()
    c.add("A", {"X-Token": "admin"})      # privileged
    c.add("B", {"X-Token": "user"})       # low-priv
    return c


class BFLAVulnApp:
    """Admin function reachable by ANY valid session."""
    def send(self, req):
        if urlparse(req.url).path.endswith("/admin/users") and req.headers.get("X-Token"):
            return HTTPResponse(200, {}, '["alice","bob"]')
        return HTTPResponse(403, {}, "no")


class BFLASecureApp:
    def send(self, req):
        if urlparse(req.url).path.endswith("/admin/users") and req.headers.get("X-Token") == "admin":
            return HTTPResponse(200, {}, '["alice","bob"]')
        return HTTPResponse(403, {}, "forbidden")


def test_bfla_detected():
    t = BFLATester(_eng(), _ctx(), inner_transport=BFLAVulnApp(),
                   evidence_root=str(Path(tempfile.mkdtemp())))
    f = t.test_function("GET", "https://app.target.test/api/admin/users",
                        low="B", privileged="A")
    assert f is not None and f.vuln_class == "access-control"
    assert f.severity == Severity.HIGH and len(f.evidence) == 2


def test_bfla_secure_app_no_finding():
    t = BFLATester(_eng(), _ctx(), inner_transport=BFLASecureApp(),
                   evidence_root=str(Path(tempfile.mkdtemp())))
    assert t.test_function("GET", "https://app.target.test/api/admin/users", "B", "A") is None


def test_bfla_mutating_guarded():
    t = BFLATester(_eng(), _ctx(), inner_transport=BFLAVulnApp(),
                   evidence_root=str(Path(tempfile.mkdtemp())))
    try:
        t.test_function("DELETE", "https://app.target.test/api/admin/users", "B")
        assert False, "mutating should be guarded"
    except PermissionError:
        pass


# ---- auth bypass -----------------------------------------------------------

class BypassApp:
    """Protected page served to EVERYONE (no auth enforcement)."""
    def send(self, req):
        return HTTPResponse(200, {}, "secret dashboard data")


class EnforcedApp:
    def send(self, req):
        return HTTPResponse(200, {}, "secret") if req.headers.get("X-Token") == "good" \
            else HTTPResponse(302, {"Location": "/login"}, "")


def test_auth_bypass_detected():
    c = AuthContext(); c.add("A", {"X-Token": "good"})
    t = AuthBypassTester(_eng(), inner_transport=BypassApp(),
                         evidence_root=str(Path(tempfile.mkdtemp())))
    f = t.test(" https://app.target.test/dashboard".strip(), c.get("A"),
               marker="secret dashboard data")
    assert f is not None and f.cwe == "CWE-306"


def test_auth_enforced_no_finding():
    c = AuthContext(); c.add("A", {"X-Token": "good"})
    t = AuthBypassTester(_eng(), inner_transport=EnforcedApp(),
                         evidence_root=str(Path(tempfile.mkdtemp())))
    assert t.test("https://app.target.test/dashboard", c.get("A")) is None


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn(); passed += 1; print(f"  PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
