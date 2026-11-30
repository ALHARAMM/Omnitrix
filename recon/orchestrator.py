"""ReconEngine — passive recon orchestration.

Ties the four modules together against an engagement: feed it text/files (for
secrets), seeds (for buckets), resolved CNAME pairs (for takeovers), and a URL
corpus (for exposed endpoints — typically the surface inventory). Everything is
passive and scope-aware; external tools are opt-in via recon.sources.

Bucket candidates and takeovers are candidates only — ownership defaults to
"unknown" until a verifier (recon.sources / the ARGUS 3-check) confirms.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from recon.model import ReconResult
from recon import secrets as secrets_mod
from recon import buckets as buckets_mod
from recon import takeover as takeover_mod
from recon import endpoints as endpoints_mod


class ReconEngine:
    def __init__(self, engagement=None):
        self.engagement = engagement
        self.result = ReconResult()
        self._texts: list[tuple[str, str]] = []     # (text, source)
        self._urls: list[str] = []
        self._cname_pairs: list[tuple[str, str]] = []

    # -- ingest -----------------------------------------------------------

    def add_text(self, text: str, source: str = "") -> None:
        self._texts.append((text, source))

    def add_files(self, paths) -> None:
        self.result.secrets.extend(secrets_mod.scan_files(paths))

    def add_urls(self, urls) -> None:
        self._urls.extend(u for u in urls if u)

    def add_surface(self, surface_builder) -> None:
        """Pull the URL corpus straight from a SurfaceBuilder."""
        self._urls.extend(ep.url for ep in surface_builder._endpoints.values())

    def add_resolved(self, subdomain: str, cname: str) -> None:
        self._cname_pairs.append((subdomain, cname))

    # -- scope ------------------------------------------------------------

    def _host_in_scope(self, host_or_url: str) -> bool:
        if self.engagement is None:
            return True
        from core.scope import in_scope
        target = host_or_url if "://" in host_or_url else "https://" + host_or_url
        return in_scope(self.engagement, target)[0]

    def _scope_seeds(self):
        if self.engagement is None:
            return []
        return list(self.engagement.scope_in)

    # -- run --------------------------------------------------------------

    def run(self, bucket_seeds=None) -> ReconResult:
        # secrets (from provided text; files already scanned on ingest)
        for text, source in self._texts:
            self.result.secrets.extend(secrets_mod.detect_secrets(text, source))

        # exposed endpoints (scope-filtered)
        urls = [u for u in self._urls if self._host_in_scope(u)]
        self.result.exposed.extend(endpoints_mod.scan_exposed(urls))

        # takeovers (scope-filtered on the subdomain)
        pairs = [(s, c) for (s, c) in self._cname_pairs if self._host_in_scope(s)]
        self.result.takeovers.extend(takeover_mod.scan_takeovers(pairs))

        # bucket candidates (name generation only — passive)
        seeds = list(bucket_seeds or []) + self._scope_seeds()
        if seeds:
            self.result.buckets.extend(buckets_mod.generate_bucket_candidates(seeds))

        self._dedup()
        return self.result

    def _dedup(self) -> None:
        r = self.result
        r.secrets = list({s.fingerprint or (s.kind, s.preview): s for s in r.secrets}.values())
        r.buckets = list({(b.provider, b.name): b for b in r.buckets}.values())
        r.takeovers = list({t.subdomain: t for t in r.takeovers}.values())
        r.exposed = list({(e.category, e.url): e for e in r.exposed}.values())

    def persist(self, path: Path | str) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.result.to_dict(), indent=2), encoding="utf-8")
        return path
