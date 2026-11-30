"""Asset graph — the source of truth for what exists on the target.

Deduplicated by (type, value); parent-child containment
root_domain → subdomain → service → endpoint."""
from __future__ import annotations

from urllib.parse import urlparse

from graph.model import Asset, AssetType


class AssetGraph:
    def __init__(self):
        self._by_key: dict[str, Asset] = {}
        self._by_id: dict[str, Asset] = {}

    def add(self, value: str, type: AssetType, parent_id: str | None = None,
            meta: dict | None = None) -> Asset:
        a = Asset(value=value, type=type, parent_id=parent_id, meta=meta or {})
        existing = self._by_key.get(a.key())
        if existing:
            if parent_id and not existing.parent_id:
                existing.parent_id = parent_id
            return existing
        self._by_key[a.key()] = a
        self._by_id[a.asset_id] = a
        return a

    def get(self, asset_id: str) -> Asset | None:
        return self._by_id.get(asset_id)

    def mark_tested(self, asset_id: str) -> None:
        a = self._by_id.get(asset_id)
        if a:
            a.tested = True

    def children(self, asset_id: str) -> list[Asset]:
        return [a for a in self._by_id.values() if a.parent_id == asset_id]

    def by_type(self, type: AssetType) -> list[Asset]:
        return [a for a in self._by_id.values() if a.type == type]

    def all(self) -> list[Asset]:
        return list(self._by_id.values())

    # -- convenience: seed from a URL, creating the containment chain --------

    def add_url(self, url: str) -> Asset:
        parts = urlparse(url if "://" in url else "https://" + url)
        host = (parts.hostname or "").lower()
        if not host:
            return self.add(url, AssetType.ENDPOINT)
        labels = host.split(".")
        apex = ".".join(labels[-2:]) if len(labels) >= 2 else host
        root = self.add(apex, AssetType.ROOT_DOMAIN)
        parent = root
        if host != apex:
            parent = self.add(host, AssetType.SUBDOMAIN, parent_id=root.asset_id)
        path = parts.path or "/"
        ep_value = f"{parts.scheme}://{host}{path}"
        if parts.query:
            ep_value += "?" + parts.query
        return self.add(ep_value, AssetType.ENDPOINT, parent_id=parent.asset_id)
