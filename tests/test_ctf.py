"""CTF mode tests — offline, with a fake lab transport that mimics Micro-CMS."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse, EvidenceEngine
from ctf import compliance, flag
from ctf.solver import CTFSolver, CTFConfig
from ctf.model import CTFResult
from learning.store import RuleStore
from learning.model import RuleKind, Confidence
from hunters.post_injection import PostBodyXSSHunter, PathSQLiHunter, MARKER

F_IDOR = "^FLAG^" + "a" * 64 + "$FLAG$"
F_SQLI = "^FLAG^" + "b" * 64 + "$FLAG$"
F_BODY = "^FLAG^" + "c" * 64 + "$FLAG$"
F_TITLE = "^FLAG^" + "d" * 64 + "$FLAG$"


class FakeLab:
    """Simulates a Micro-CMS-style Hacker101 lab."""
    def send(self, req):
        url = req.url
        path = urlparse(url).path.strip("/")
        if "%27" in url:                                 # quote in path → SQLi
            return HTTPResponse(200, {}, f"ok {F_SQLI}")
        if path.endswith("page/edit/7"):                 # IDOR: private page via edit
            return HTTPResponse(200, {}, f"<textarea>{F_IDOR}</textarea>")
        if path.endswith("page/7"):                      # private page itself
            return HTTPResponse(403, {}, "Forbidden")
        if path.endswith("page/create") and req.method == "POST":
            return HTTPResponse(200, {}, f"<img flag=\"{F_BODY}\" onerror=x>")
        if path in ("", "/"):                            # index listing → title XSS
            return HTTPResponse(200, {}, f"<li><script>alert('{F_TITLE}')</script></li>")
        return HTTPResponse(200, {}, "<html>nothing</html>")


def _ctf_eng(**kw):
    base = dict(name="lab", engagement_type="ctf",
                scope_in=["*.ctf.hacker101.com"])
    base.update(kw)
    return Engagement(**base)


# -- gate -------------------------------------------------------------------

def test_gate_requires_ctf_type():
    e = Engagement(name="x", engagement_type="bugbounty")
    d = compliance.ctf_gate(e, "https://x.ctf.hacker101.com/")
    assert d.allowed is False and any("not 'ctf'" in r for r in d.reasons)


def test_gate_allows_known_lab():
    assert compliance.ctf_gate(_ctf_eng(), "https://x.ctf.hacker101.com/").allowed is True
    assert compliance.is_lab_host("https://foo.web-security-academy.net/lab") is True


def test_gate_blocks_non_lab_without_attestation():
    e = _ctf_eng()
    assert compliance.ctf_gate(e, "https://app.realcompany.com/").allowed is False
    e2 = _ctf_eng(ctf_authorized=True)
    assert compliance.ctf_gate(e2, "https://app.realcompany.com/").allowed is True


# -- flag extraction --------------------------------------------------------

def test_extract_flags():
    assert flag.extract_flags(f"junk {F_IDOR} junk", "hacker101") == [F_IDOR]
    assert "flag{hello_world}" in flag.extract_flags("x flag{hello_world} y", "brace")


# -- POST / path hunters ----------------------------------------------------

def test_post_body_xss_hunter_detects_reflection():
    e = Engagement(name="t", scope_in=["*.ctf.hacker101.com"],
                   automated_tools_allowed=True, safe_harbor=True)

    class T:
        def send(self, req):
            return HTTPResponse(200, {"Content-Type": "text/html"},
                                f"rendered <{MARKER}> here")
    eng = EvidenceEngine(Path(tempfile.mkdtemp()), transport=T())
    h = PostBodyXSSHunter(e, eng)
    f = h.hunt("https://app.ctf.hacker101.com/page/create")
    assert f is not None and f.vuln_class == "xss-post"


def test_path_sqli_hunter_detects_error():
    e = Engagement(name="t", scope_in=["*.ctf.hacker101.com"],
                   automated_tools_allowed=True, safe_harbor=True)

    class T:
        def send(self, req):
            assert "%27" in req.url                      # quote injected into path
            return HTTPResponse(500, {}, "You have an error in your SQL syntax")
    eng = EvidenceEngine(Path(tempfile.mkdtemp()), transport=T())
    h = PathSQLiHunter(e, eng)
    f = h.hunt("https://app.ctf.hacker101.com/page/edit/1")
    assert f is not None and f.vuln_class == "sqli-path"


# -- solver end to end ------------------------------------------------------

def test_solver_captures_all_flags():
    e = _ctf_eng()
    solver = CTFSolver(e, "https://x.ctf.hacker101.com/", transport=FakeLab(),
                       config=CTFConfig(platform="hacker101"))
    result = solver.solve()
    vals = set(result.values())
    assert {F_IDOR, F_SQLI, F_BODY, F_TITLE} <= vals
    techs = {f.technique for f in result.flags}
    assert {"path-idor", "path-sqli", "post-body-xss", "title-xss"} <= techs


def test_solver_blocked_on_non_lab():
    e = _ctf_eng(scope_in=["*.realcompany.com"])
    solver = CTFSolver(e, "https://app.realcompany.com/", transport=FakeLab())
    try:
        solver.solve()
        assert False, "should be blocked"
    except PermissionError:
        pass


def test_solver_feeds_learning_loop():
    e = _ctf_eng()
    store = RuleStore(Path(tempfile.mkdtemp()) / "rules.json")
    solver = CTFSolver(e, "https://x.ctf.hacker101.com/", transport=FakeLab(),
                       config=CTFConfig(platform="hacker101"))
    solver.solve(learn_store=store)
    # solved classes became HIGH-confidence discovery rules
    classes = {r.vuln_class for r in store.active() if r.kind == RuleKind.DISCOVERY}
    assert {"idor", "sqli", "xss"} <= classes
    assert all(r.confidence == Confidence.HIGH for r in store.active())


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
