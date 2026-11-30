"""Coverage ledger — reads both graphs to report what was tested."""
from __future__ import annotations

from graph.model import AssetType, NodeType


def coverage(asset_graph, exploration_graph, in_scope_types=(AssetType.ENDPOINT,)) -> dict:
    """Per-asset tested/untested + linked exploration nodes, plus completeness."""
    assets = [a for a in asset_graph.all() if a.type in in_scope_types]
    rows = []
    tested = 0
    for a in assets:
        linked = exploration_graph.nodes_for_asset(a.asset_id)
        intents = [n for n in linked if n.type == NodeType.INTENT]
        findings = [n for n in linked if n.type == NodeType.FINDING]
        is_tested = a.tested or bool(intents)
        if is_tested:
            tested += 1
        rows.append({
            "asset_id": a.asset_id, "value": a.value, "tested": is_tested,
            "intents": len(intents), "findings": len(findings),
        })
    total = len(assets)
    return {
        "total_assets": total,
        "tested_assets": tested,
        "untested_assets": total - tested,
        "completeness": round(tested / total, 3) if total else 1.0,
        "findings": len(exploration_graph.findings()),
        "rows": rows,
    }
