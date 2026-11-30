"""SurfaceBuilder — assemble the injection-point inventory and the hunt plan.

Feed it raw material (URLs, HTML, JS, OpenAPI) and/or passive sources, and it
produces:
  * a deduped, scope-filtered, prioritized list of InjectionPoints
  * a hunt plan splitting autonomous hunters (run now) from multi-step ones
    (operator-driven Burp path), ready to hand to hunters.bindings.get_hunter.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from surface.model import Endpoint, InjectionPoint
from surface import extract, classify
from hunters.bindings import get_hunter

_NON_HTML_EXT = re.compile(r"(?i)\.(js|json|css|png|jpe?g|gif|svg|ico|woff2?|map|pdf|zip)(\?|$)")


def _looks_html(ep: Endpoint) -> bool:
    if "html" in (ep.content_type or "").lower():
        return True
    if ep.method.upper() != "GET":
        return False
    return not _NON_HTML_EXT.search(ep.url or "")


class SurfaceBuilder:
    def __init__(self, engagement=None):
        self.engagement = engagement
        self._endpoints: dict[str, Endpoint] = {}
        self.notes: list[str] = []

    # -- ingest -----------------------------------------------------------

    def add_endpoint(self, ep: Endpoint) -> None:
        self._endpoints.setdefault(ep.key(), ep)

    def add_url(self, url: str, source: str = "manual") -> None:
        self.add_endpoint(extract.extract_from_url(url, source))

    def add_html(self, html: str, base_url: str) -> None:
        self.add_endpoint(Endpoint(url=base_url, method="GET",
                                   content_type="text/html", source="crawl"))
        for ep in extract.extract_forms(html, base_url):
            self.add_endpoint(ep)

    def add_js(self, js: str, base_url: str) -> None:
        for ep in extract.extract_urls_from_js(js, base_url):
            self.add_endpoint(ep)

    def add_openapi(self, spec, base_url: str = "") -> None:
        for ep in extract.extract_from_openapi(spec, base_url):
            self.add_endpoint(ep)

    def add_burp_history(self, entries) -> None:
        """Ingest Burp proxy history (from mcp__burp__get_proxy_http_history)."""
        from adapters.burp import ingest_proxy_history
        for ep in ingest_proxy_history(entries):
            self.add_endpoint(ep)

    # optional passive/active sources (guarded; see surface.sources)
    def add_source(self, fn, *args, **kwargs) -> str:
        eps, note = fn(*args, **kwargs)
        for ep in eps:
            self.add_endpoint(ep)
        self.notes.append(f"{getattr(fn, '__name__', 'source')}: {note} ({len(eps)} endpoints)")
        return note

    # -- build ------------------------------------------------------------

    def _in_scope(self, url: str) -> bool:
        if self.engagement is None:
            return True
        from core.scope import in_scope
        return in_scope(self.engagement, url)[0]

    def build(self) -> list[InjectionPoint]:
        points: dict[str, InjectionPoint] = {}

        def add_point(url, method, param, location, classes, source):
            classes = [c for c in classes if c]
            if not classes:
                return
            ip = InjectionPoint(url=url, method=method, param=param, location=location,
                                source=source, suspected_classes=sorted(set(classes)),
                                priority=classify.priority_for(classes))
            existing = points.get(ip.key())
            if existing:
                existing.suspected_classes = sorted(set(existing.suspected_classes) | set(classes))
                existing.priority = max(existing.priority, ip.priority)
            else:
                points[ip.key()] = ip

        for ep in self._endpoints.values():
            if not self._in_scope(ep.url):
                continue
            html = _looks_html(ep)
            # per-parameter points
            loc = "form" if ep.source == "form" and ep.method != "GET" else (
                "query" if ep.method == "GET" else "body")
            for p in ep.params:
                add_point(ep.url, ep.method, p, loc, classify.classify_param(p), ep.source)
            # endpoint-level points (param-independent classes)
            ep_classes = classify.classify_endpoint(ep.url, ep.method, ep.content_type, html)
            add_point(ep.url, ep.method, "", "endpoint", ep_classes, ep.source)

        return sorted(points.values(), key=lambda ip: (-ip.priority, ip.url))

    # -- orchestration ----------------------------------------------------

    def hunt_plan(self) -> dict:
        """Turn the inventory into a de-duplicated, prioritized plan."""
        autonomous: dict[tuple, dict] = {}
        multistep: dict[tuple, dict] = {}
        for ip in self.build():
            for slug in ip.suspected_classes:
                try:
                    needs_multi = get_hunter(slug).requires_multistep
                except KeyError:
                    continue
                key = (slug, ip.method, ip.url)
                bucket = multistep if needs_multi else autonomous
                if key not in bucket:
                    bucket[key] = {"slug": slug, "url": ip.url, "method": ip.method,
                                   "param": ip.param, "priority": ip.priority}
        a = sorted(autonomous.values(), key=lambda d: (-d["priority"], d["slug"]))
        m = sorted(multistep.values(), key=lambda d: (-d["priority"], d["slug"]))
        return {"autonomous": a, "multistep": m,
                "counts": {"autonomous": len(a), "multistep": len(m),
                           "endpoints": len(self._endpoints)}}

    def persist(self, path: Path | str) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "endpoints": [e.key() for e in self._endpoints.values()],
            "injection_points": [ip.to_dict() for ip in self.build()],
            "hunt_plan": self.hunt_plan(),
            "notes": self.notes,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path
