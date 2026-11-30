"""Exploration graph — the per-task reasoning/progress graph + anchors."""
from __future__ import annotations

from graph.model import Node, NodeType, Edge, EdgeType


class ExplorationGraph:
    def __init__(self):
        self._nodes: dict[str, Node] = {}
        self._edges: list[Edge] = []
        # anchors: node_id -> set(asset_id)
        self._anchors: dict[str, set[str]] = {}

    def add_node(self, type: NodeType, label: str, data: dict | None = None) -> Node:
        n = Node(type=type, label=label, data=data or {})
        self._nodes[n.node_id] = n
        return n

    def add_edge(self, src: str, dst: str, type: EdgeType) -> Edge:
        e = Edge(src=src, dst=dst, type=type)
        self._edges.append(e)
        return e

    def anchor(self, node_id: str, asset_id: str) -> None:
        self._anchors.setdefault(node_id, set()).add(asset_id)

    # -- queries ----------------------------------------------------------

    def get(self, node_id: str) -> Node | None:
        return self._nodes.get(node_id)

    def by_type(self, type: NodeType) -> list[Node]:
        return [n for n in self._nodes.values() if n.type == type]

    def findings(self): return self.by_type(NodeType.FINDING)
    def intents(self): return self.by_type(NodeType.INTENT)
    def facts(self): return self.by_type(NodeType.FACT)

    def assets_for_node(self, node_id: str) -> set[str]:
        return set(self._anchors.get(node_id, set()))

    def nodes_for_asset(self, asset_id: str) -> list[Node]:
        out = []
        for nid, assets in self._anchors.items():
            if asset_id in assets and nid in self._nodes:
                out.append(self._nodes[nid])
        return out

    def lineage(self, node_id: str) -> list[Edge]:
        """All edges whose src or dst is this node (its local lineage)."""
        return [e for e in self._edges if e.src == node_id or e.dst == node_id]

    def all_nodes(self): return list(self._nodes.values())
    def all_edges(self): return list(self._edges)
