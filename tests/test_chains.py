"""Attack-chain / todolist tests — simulates the Hacker101 API challenge."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse
from autonomy.chains import (
    AttackChain, ChainStep, ChainRunner, FactStore, TraceStore,
)
from autonomy.engine import AutonomousEngine

FLAG_REG = "^FLAG^" + "a" * 64 + "$FLAG$"
TOKEN = "deadbeef12345678"


class FakeAPI:
    """register -> flag; login -> token; GET user with token -> data."""
    def send(self, req):
        p = urlparse(req.url).path
        if req.method == "POST" and p.endswith("/api/v1/user/login"):
            return HTTPResponse(201, {"Content-Type": "application/json"},
                                f'{{"token":"{TOKEN}"}}')
        if req.method == "POST" and p.endswith("/api/v1/user"):
            return HTTPResponse(201, {}, f'{{"username":"omnitrix2","flag":"{FLAG_REG}"}}')
        if req.method == "GET" and p.endswith("/api/v1/user"):
            if req.headers.get("X-Token", "") == TOKEN:
                return HTTPResponse(200, {}, '{"username":"omnitrix2"}')
            return HTTPResponse(401, {}, '{"error":"Invalid Token"}')
        return HTTPResponse(404, {}, "nf")


def _eng():
    return Engagement(name="h101", engagement_type="ctf",
                      scope_in=["*.ctf.hacker101.com"])


def _full_chain():
    return AttackChain("api-auth", [
        ChainStep("register", method="POST", path="api/v1/user",
                  headers={"Content-Type": "application/x-www-form-urlencoded"},
                  body="username=omnitrix2&password=Passw0rd!"),
        ChainStep("login", method="POST", path="api/v1/user/login",
                  headers={"Content-Type": "application/x-www-form-urlencoded"},
                  body="username=omnitrix2&password=Passw0rd!",
                  extract={"token": r'"token":"([0-9a-f]+)"'}),
        ChainStep("access", method="GET", path="api/v1/user",
                  headers={"X-Token": "{token}"},
                  extract={"username": r'"username":"([^"]+)"'},
                  emits_finding="access-control"),
    ])


def test_chain_passes_facts_and_captures_flag():
    r = ChainRunner(_eng(), "https://x.ctf.hacker101.com/", transport=FakeAPI(),
                    flag_platform="hacker101")
    res = r.run(_full_chain())
    assert res.steps_run == ["register", "login", "access"]      # ordered by prereqs
    assert res.facts.get("token") == TOKEN                       # fact flowed forward
    assert res.facts.get("username") == "omnitrix2"
    assert FLAG_REG in res.flags                                 # flag captured mid-chain
    assert any(f["vuln_class"] == "access-control" for f in res.findings)


def test_step_blocked_until_prereq_exists():
    # access needs {token} but no login step produces it
    chain = AttackChain("broken", [
        ChainStep("register", method="POST", path="api/v1/user",
                  headers={"Content-Type": "application/x-www-form-urlencoded"},
                  body="username=o&password=p"),
        ChainStep("access", method="GET", path="api/v1/user",
                  headers={"X-Token": "{token}"}),
    ])
    r = ChainRunner(_eng(), "https://x.ctf.hacker101.com/", transport=FakeAPI())
    res = r.run(chain)
    assert "register" in res.steps_run and "access" not in res.steps_run
    assert any("never became ready" in n for n in res.notes)


def test_trace_sharing():
    traces = TraceStore()
    r = ChainRunner(_eng(), "https://x.ctf.hacker101.com/", transport=FakeAPI(),
                    traces=traces, flag_platform="hacker101")
    r.run(_full_chain())
    assert traces.search("token")                                # login trace is reusable
    assert len(traces.all()) >= 3


def test_out_of_scope_step_denied():
    r = ChainRunner(_eng(), "https://evil.example/", transport=FakeAPI())
    res = r.run(AttackChain("x", [ChainStep("s", method="GET", path="api/v1/user")]))
    assert any("denied" in n for n in res.notes) and res.steps_run == []


def test_seed_facts_satisfy_prereqs():
    # a token provided up front lets 'access' run with no login step
    r = ChainRunner(_eng(), "https://x.ctf.hacker101.com/", transport=FakeAPI(),
                    facts=FactStore({"token": TOKEN}))
    res = r.run(AttackChain("seeded", [
        ChainStep("access", method="GET", path="api/v1/user",
                  headers={"X-Token": "{token}"},
                  extract={"username": r'"username":"([^"]+)"'})]))
    assert "access" in res.steps_run and res.facts.get("username") == "omnitrix2"


def test_engine_run_chain_integration():
    e = _eng()
    eng = AutonomousEngine(e, transport=FakeAPI(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    res = eng.run_chain(_full_chain(), "https://x.ctf.hacker101.com/",
                        flag_platform="hacker101")
    assert FLAG_REG in res.flags
    assert eng.facts.get("token") == TOKEN                       # shared engine memory
    from graph.model import NodeType
    assert len(eng.exploration.by_type(NodeType.FINDING)) >= 1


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
