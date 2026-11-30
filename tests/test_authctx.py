"""Grey-box / two-account auth tests — offline."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Severity, FindingStatus
from engines.evidence import HTTPResponse, HTTPRequest
from authctx.context import AuthContext
from authctx.transport import AuthTransport
from authctx.bola import CrossAccountTester
from core import poe

MARKER = "SSN:123-45-6789"           # account A's private data
OBJ = "https://app.target.test/api/account/1"


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


def _ctx():
    c = AuthContext()
    c.add("A", {"X-Token": "tokA"})
    c.add("B", {"X-Token": "tokB"})
    return c


class VulnApp:
    """Broken object-level auth: ANY valid session reads account 1."""
    def send(self, req):
        tok = req.headers.get("X-Token", "")
        if tok in ("tokA", "tokB") and urlparse(req.url).path.endswith("/account/1"):
            return HTTPResponse(200, {}, f'{{"owner":"alice","ssn":"{MARKER}"}}')
        return HTTPResponse(401, {}, "no")


class SecureApp:
    """Only the owner (A) reads account 1; B is forbidden."""
    def send(self, req):
        tok = req.headers.get("X-Token", "")
        if tok == "tokA":
            return HTTPResponse(200, {}, f'{{"owner":"alice","ssn":"{MARKER}"}}')
        if tok == "tokB":
            return HTTPResponse(403, {}, "forbidden")
        return HTTPResponse(401, {}, "no")


def test_auth_context_from_burp():
    raw = ("GET /api/me HTTP/1.1\r\nHost: app.target.test\r\n"
           "Cookie: session=abc123\r\nX-Token: tok9\r\nUser-Agent: x\r\n\r\n")
    c = AuthContext()
    acc = c.add_from_burp("A", raw)
    assert acc.headers.get("Cookie") == "session=abc123"
    assert acc.headers.get("X-Token") == "tok9"
    assert acc.is_populated()


def test_account_repr_masks_values():
    c = _ctx()
    assert "tokA" not in repr(c.get("A"))      # session value never printed


def test_auth_transport_injects_session():
    seen = {}

    class T:
        def send(self, req):
            seen.update(req.headers)
            return HTTPResponse(200, {}, "ok")
    at = AuthTransport(_ctx().get("A"), T())
    at.send(HTTPRequest("GET", OBJ, {"User-Agent": "x"}))
    assert seen.get("X-Token") == "tokA" and seen.get("User-Agent") == "x"


def test_validate_live_session():
    v = _ctx().validate(VulnApp(), OBJ)
    assert v["A"]["live"] is True and v["A"]["status"] == 200


def test_bola_detected_on_vulnerable_app():
    t = CrossAccountTester(_eng(), _ctx(), inner_transport=VulnApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    f = t.test_object(OBJ, owner="A", other="B", owner_marker=MARKER)
    assert f is not None
    assert f.vuln_class == "idor" and f.severity == Severity.HIGH
    assert f.status == FindingStatus.CANDIDATE
    assert len(f.evidence) == 4                 # both exchanges (req+resp each)
    assert "proof-ceiling" in f.description
    # POE: the owner-private marker is in B's sealed response → verifiable
    assert poe.verify_finding(f)["status"] == "verified"


def test_no_finding_on_secure_app():
    t = CrossAccountTester(_eng(), _ctx(), inner_transport=SecureApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    assert t.test_object(OBJ, "A", "B", MARKER) is None     # B got 403


def test_requires_both_accounts():
    c = AuthContext(); c.add("A", {"X-Token": "tokA"})
    t = CrossAccountTester(_eng(), c, inner_transport=VulnApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    try:
        t.test_object(OBJ, "A", "B", MARKER)
        assert False
    except ValueError:
        pass


def test_out_of_scope_refused():
    t = CrossAccountTester(_eng(), _ctx(), inner_transport=VulnApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    try:
        t.test_object("https://evil.example/api/account/1", "A", "B")
        assert False
    except PermissionError:
        pass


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
