"""Graph node/edge models for the dual-graph."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class AssetType(str, Enum):
    ROOT_DOMAIN = "root_domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    SERVICE = "service"
    ENDPOINT = "endpoint"


@dataclass
class Asset:
    value: str
    type: AssetType
    asset_id: str = field(default_factory=lambda: _id("asset"))
    parent_id: str | None = None
    tested: bool = False
    meta: dict = field(default_factory=dict)

    def key(self) -> str:
        return f"{self.type.value}:{self.value.lower()}"

    def to_dict(self) -> dict:
        d = asdict(self); d["type"] = self.type.value; return d


class NodeType(str, Enum):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    HINT = "hint"


class EdgeType(str, Enum):
    SPAWNS = "spawns"          # goal -> intent
    YIELDS = "yields"          # intent -> fact
    DERIVED_FROM = "derived_from"  # fact -> intent
    PROVES = "proves"          # intent -> finding


@dataclass
class Node:
    type: NodeType
    label: str
    node_id: str = field(default_factory=lambda: _id("node"))
    data: dict = field(default_factory=dict)
    status: str = "open"

    def to_dict(self) -> dict:
        d = asdict(self); d["type"] = self.type.value; return d


@dataclass
class Edge:
    src: str
    dst: str
    type: EdgeType

    def to_dict(self) -> dict:
        d = asdict(self); d["type"] = self.type.value; return d
