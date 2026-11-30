"""Unified deep-analysis orchestration (Phase 12).

Ties the per-capability analyzers (DOM-XSS, GraphQL-deep, OAuth/session, SAML,
WebSocket, business-logic) into ONE place that produces normalized candidate
findings, enriches each with a suggested CVSS, and deduplicates — so the new
subsystems are integrated, not 13 isolated modules.

Everything here is pure analysis over artifacts the engine/agent already
collected (JS bodies, probe responses, authorize URLs, SAML blobs). It emits
CANDIDATES only; confirmation/review stays in the lifecycle.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from hunters import dom_xss, graphql_deep, websocket_deep
from authz import oauth_deep, saml as saml_mod
from autonomy import business_logic as bl
from reporting.cvss import suggest_for_class


@dataclass
class Candidate:
    vuln_class: str
    severity: str
    url: str = ""
    detail: str = ""
    cvss: dict = field(default_factory=dict)
    source: str = ""

    def to_dict(self):
        return {"vuln_class": self.vuln_class, "severity": self.severity,
                "url": self.url, "detail": self.detail,
                "cvss": self.cvss, "source": self.source}


def _enrich(c: Candidate) -> Candidate:
    s = suggest_for_class(c.vuln_class)
    if s:
        c.cvss = {"score": s["score"], "severity": s["severity"], "vector": s["vector"]}
    return c


class DeepAnalyzer:
    def __init__(self):
        self._cands: dict[tuple, Candidate] = {}

    def _add(self, c: Candidate):
        self._cands[(c.vuln_class, c.url, c.detail[:40])] = _enrich(c)

    # -- per-artifact entry points ----------------------------------------

    def from_js(self, js: str, url: str = ""):
        for f in dom_xss.analyze_js(js) + dom_xss.analyze_postmessage(js):
            self._add(Candidate("xss", "medium" if f.confidence != "high" else "high",
                                url, f"DOM flow {f.source} -> {f.sink} ({f.confidence})",
                                source="dom-xss"))

    def from_graphql(self, url: str, **responses):
        for issue in graphql_deep.analyze(**responses):
            self._add(Candidate("graphql", issue["severity"], url,
                                issue["detail"], source="graphql-deep"))

    def from_oauth(self, authorize_url: str):
        for issue in oauth_deep.analyze_authorize(authorize_url).get("issues", []):
            self._add(Candidate("oauth", issue["severity"], authorize_url,
                                issue["detail"], source="oauth-deep"))

    def from_saml(self, saml_xml: str, url: str = ""):
        for issue in saml_mod.analyze(saml_xml).get("issues", []):
            self._add(Candidate("access-control", issue["severity"], url,
                                f"SAML: {issue['detail']}", source="saml"))

    def from_websocket(self, url: str, status_code: int, auth_via_cookie: bool):
        r = websocket_deep.detect_cswsh(status_code, auth_via_cookie)
        if r["cswsh"]:
            self._add(Candidate("websocket", "high", url, r["detail"], source="ws-deep"))

    def from_workflow(self, workflow: bl.Workflow):
        for h in bl.analyze(workflow):
            sev = "high" if h.kind in ("priv-esc", "ownership-idor", "price-tamper") else "medium"
            self._add(Candidate("business-logic", sev, h.step,
                                f"{h.kind}: {h.rationale} — test: {h.test}",
                                source="business-logic"))

    # -- output -----------------------------------------------------------

    def candidates(self) -> list[Candidate]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(self._cands.values(), key=lambda c: order.get(c.severity, 5))

    def summary(self) -> dict:
        cs = self.candidates()
        by = {}
        for c in cs:
            by[c.source] = by.get(c.source, 0) + 1
        return {"total": len(cs), "by_source": by}
