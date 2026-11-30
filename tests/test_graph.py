"""Dual-graph + coverage tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from graph.assets import AssetGraph
from graph.exploration import ExplorationGraph
from graph.model import AssetType, NodeType, EdgeType
from graph.coverage import coverage


def test_asset_dedup_and_containment():
    g = AssetGraph()
    ep = g.add_url("https://app.target.test/api/x?id=1")
    assert ep.type == AssetType.ENDPOINT
    # containment: root_domain -> subdomain -> endpoint
    sub = g.get(ep.parent_id)
    assert sub.type == AssetType.SUBDOMAIN and sub.value == "app.target.test"
    root = g.get(sub.parent_id)
    assert root.type == AssetType.ROOT_DOMAIN and root.value == "target.test"
    # dedup: same endpoint again returns same id
    ep2 = g.add_url("https://app.target.test/api/x?id=1")
    assert ep2.asset_id == ep.asset_id
    assert len(g.by_type(AssetType.ENDPOINT)) == 1


def test_exploration_nodes_edges_anchors():
    eg = ExplorationGraph()
    goal = eg.add_node(NodeType.GOAL, "pwn")
    intent = eg.add_node(NodeType.INTENT, "xss on /x")
    finding = eg.add_node(NodeType.FINDING, "reflected xss")
    eg.add_edge(goal.node_id, intent.node_id, EdgeType.SPAWNS)
    eg.add_edge(intent.node_id, finding.node_id, EdgeType.PROVES)
    eg.anchor(intent.node_id, "asset_1")
    eg.anchor(finding.node_id, "asset_1")
    assert len(eg.intents()) == 1 and len(eg.findings()) == 1
    assert eg.assets_for_node(intent.node_id) == {"asset_1"}
    assert len(eg.nodes_for_asset("asset_1")) == 2
    assert len(eg.lineage(intent.node_id)) == 2


def test_coverage_ledger():
    ag = AssetGraph(); eg = ExplorationGraph()
    ep1 = ag.add_url("https://app.target.test/a")
    ep2 = ag.add_url("https://app.target.test/b")
    # test ep1 via an anchored intent; leave ep2 untested
    it = eg.add_node(NodeType.INTENT, "probe a")
    eg.anchor(it.node_id, ep1.asset_id)
    cov = coverage(ag, eg)
    assert cov["total_assets"] == 2
    assert cov["tested_assets"] == 1 and cov["untested_assets"] == 1
    assert cov["completeness"] == 0.5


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
