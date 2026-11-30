"""DeepAnalyzer wired into the engine (autopwn runs it)."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse
from autonomy.engine import AutonomousEngine
from graph.model import NodeType


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


class GraphqlApp:
    def send(self, req):
        p = urlparse(req.url).path
        if p in ("/api/v1/",):
            return HTTPResponse(200, {"Content-Type": "application/json"}, "[]")
        if p.endswith("/graphql"):
            return HTTPResponse(200, {"Content-Type": "application/json"},
                                '{"data":{"__schema":{"types":[]}}}')
        return HTTPResponse(404, {}, "nf")


def test_engine_deep_scan_graphql_direct():
    e = _eng()
    eng = AutonomousEngine(e, transport=GraphqlApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    eng.deep_scan_graphql("https://app.target.test/graphql")
    cands = eng.deep.candidates()
    gql = [c for c in cands if c.source == "graphql-deep" and c.vuln_class == "graphql"]
    assert gql and gql[0].cvss and "CVSS:3.1" in gql[0].cvss["vector"]   # enriched


def test_autopwn_runs_deep_on_graphql_seed():
    e = _eng()
    eng = AutonomousEngine(e, transport=GraphqlApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    result, api_map, gb = eng.autopwn("Assess", ["https://app.target.test/graphql"])
    # the deep layer ran and its candidate landed in the exploration graph
    assert eng.deep.summary()["total"] >= 1
    findings = eng.exploration.by_type(NodeType.FINDING)
    assert any(n.data.get("source") == "graphql-deep" for n in findings)


def test_engine_deep_scan_js():
    e = _eng()
    eng = AutonomousEngine(e, transport=GraphqlApp(),
                           evidence_root=str(Path(tempfile.mkdtemp())))
    eng.deep_scan_js("el.innerHTML = location.hash;", "https://app.target.test/a.js")
    assert any(c.source == "dom-xss" for c in eng.deep.candidates())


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
