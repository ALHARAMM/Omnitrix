"""Autonomous engine (planner/worker closed loop) tests — offline."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse
from hunters.reflection import MARKER
from graph.model import NodeType
from autonomy.engine import AutonomousEngine, Budget
from core.approval import ApprovalGate


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


class VulnHTML:
    """Every GET looks like an HTML page that reflects the XSS marker."""
    def send(self, req):
        return HTTPResponse(200, {"Content-Type": "text/html"},
                            f"<html>reflected <{MARKER}> here</html>")


def _engine(**kw):
    e = _eng()
    return AutonomousEngine(e, transport=VulnHTML(),
                            evidence_root=str(Path(tempfile.mkdtemp())), **kw)


def test_loop_finds_and_writes_to_graph():
    eng = _engine()
    # params trigger several classes incl. ssrf (multistep) and xss (autonomous)
    result = eng.run("Assess app.target.test",
                     ["https://app.target.test/s?q=1&id=1&next=/x"])
    assert len(result.findings) >= 1                       # at least the reflected XSS
    assert any(f.vuln_class == "xss" for f in result.findings)
    # dual-graph populated
    assert len(eng.exploration.by_type(NodeType.GOAL)) == 1
    assert len(eng.exploration.intents()) >= 1
    assert len(eng.exploration.findings()) >= 1


def test_loop_terminates_and_covers():
    eng = _engine(budget=Budget(max_rounds=10, max_intents=100))
    result = eng.run("Assess", ["https://app.target.test/s?q=1&id=1"])
    assert result.rounds < 10                              # converged, didn't hit the cap
    assert result.coverage["completeness"] == 1.0          # the endpoint got tested


def test_multistep_is_flagged_not_run():
    eng = _engine()
    result = eng.run("Assess", ["https://app.target.test/s?next=https://x&url=1"])
    # ssrf is multistep → skipped (flagged for Burp), never auto-exploited
    assert result.intents_skipped >= 1
    hints = [n for n in eng.exploration.all_nodes() if n.type == NodeType.HINT]
    assert any("multistep" in h.label or "ssrf" in h.label.lower() for h in hints)


def test_approval_gate_blocks_out_of_scope():
    # a gate whose engagement limits scope; feed an out-of-scope seed
    e = _eng()
    eng = AutonomousEngine(e, transport=VulnHTML(),
                           evidence_root=str(Path(tempfile.mkdtemp())),
                           gate=ApprovalGate(engagement=e))
    # out-of-scope url: the hunter's own scope assert also stops it, but the
    # engine should simply produce no findings and not crash
    result = eng.run("Assess", ["https://evil.example/s?q=1"])
    assert result.findings == []


def test_learning_reprioritizes(tmp=None):
    from learning.store import RuleStore
    from learning.model import Rule, RuleKind, Confidence
    store = RuleStore(Path(tempfile.mkdtemp()) / "rules.json")
    store.add(Rule(kind=RuleKind.DISCOVERY, vuln_class="sqli", confidence=Confidence.HIGH))
    e = _eng()
    eng = AutonomousEngine(e, transport=VulnHTML(),
                           evidence_root=str(Path(tempfile.mkdtemp())), learn_store=store)
    result = eng.run("Assess", ["https://app.target.test/s?q=1&id=1"])
    # runs without error and still covers the surface with learning applied
    assert result.coverage["completeness"] == 1.0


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
