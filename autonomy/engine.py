"""The autonomous engine: Intent, Planner, Worker, AutonomousEngine.

Closed loop (ARTEX-inspired, deterministic/heuristic planner so it runs with no
LLM; an LLM planner can replace `Planner.plan`):

    seed scope -> asset graph + GOAL node
    repeat:
        planner.plan()  -> intents for UNCOVERED (slug,url) directions
        worker.run(intent) -> approval gate -> hunter -> write-back to graphs
    until no new intents, budget exhausted, or goal proven.

Safety: the worker runs an intent only if the approval gate ALLOWs it
(read-only, in-scope). Mutating/arbitrary actions are flagged as HINT nodes for
human approval instead of auto-firing.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from schemas.engagement import FindingStatus, Severity
from engines.evidence import EvidenceEngine, DirectHTTPTransport
from hunters.bindings import get_hunter, BINDINGS
from hunters.extra_bindings import ALL_EXTRA
from surface.builder import SurfaceBuilder


def resolve_hunter(slug: str):
    """Resolve a hunter class from the core 22-registry OR the extended set."""
    if slug in BINDINGS:
        return BINDINGS[slug]
    if slug in ALL_EXTRA:
        return ALL_EXTRA[slug]
    raise KeyError(f"no hunter for slug '{slug}'")


# Extra classes the planner adds per endpoint beyond the surface hunt plan.
_EXTRA_FOR_PARAMS = ("nosqli", "sqli-path", "lfi")      # GET endpoint with params
_EXTRA_FOR_GET = ("crlf", "host-header")                # any GET
_EXTRA_FOR_WRITE = ("mass-assign", "json-sqli", "json-nosqli",   # POST/PUT endpoints
                    "json-ssti", "json-mass-assign")
from graph.assets import AssetGraph
from graph.exploration import ExplorationGraph
from graph.model import NodeType, EdgeType, AssetType
from graph.coverage import coverage
from core.approval import ApprovalGate, Decision


@dataclass
class Intent:
    slug: str
    url: str
    method: str = "GET"
    asset_id: str = ""
    priority: int = 1
    status: str = "pending"          # pending | done | skipped | blocked
    intent_id: str = ""


@dataclass
class Budget:
    max_rounds: int = 20
    max_intents: int = 200

    def to_dict(self): return {"max_rounds": self.max_rounds, "max_intents": self.max_intents}


@dataclass
class EngineResult:
    goal: str
    rounds: int = 0
    intents_run: int = 0
    intents_skipped: int = 0
    findings: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def summary(self) -> dict:
        return {"goal": self.goal, "rounds": self.rounds,
                "intents_run": self.intents_run, "intents_skipped": self.intents_skipped,
                "findings": len(self.findings), "completeness": self.coverage.get("completeness")}


class Planner:
    """Sole intent generator: dispatch one intent per uncovered (slug,url)."""

    def __init__(self, learn_store=None):
        self.learn_store = learn_store

    def plan(self, surface: SurfaceBuilder, covered: set[tuple]) -> list[Intent]:
        plan = surface.hunt_plan()
        if self.learn_store is not None:
            from learning import prioritize
            plan = prioritize.prioritize_plan(self.learn_store, plan)
        intents: list[Intent] = []
        for job in plan.get("autonomous", []) + plan.get("multistep", []):
            key = (job["slug"], job["url"])
            if key in covered:
                continue
            intents.append(Intent(slug=job["slug"], url=job["url"],
                                  method=job.get("method", "GET"),
                                  priority=job.get("priority", 1)))
        # extended classes beyond the core registry, per endpoint
        for key, intent in self._extra_intents(surface).items():
            if key not in covered and not any(i.slug == intent.slug and i.url == intent.url
                                              for i in intents):
                intents.append(intent)
        intents.sort(key=lambda i: -i.priority)
        return intents

    def _extra_intents(self, surface: SurfaceBuilder) -> dict:
        from urllib.parse import urlparse, parse_qsl
        out: dict = {}
        for ep in surface._endpoints.values():
            has_params = bool(parse_qsl(urlparse(ep.url).query))
            classes = list(_EXTRA_FOR_GET)
            if has_params:
                classes += list(_EXTRA_FOR_PARAMS)
            if ep.method.upper() in ("POST", "PUT", "PATCH"):
                classes += list(_EXTRA_FOR_WRITE)
            for slug in classes:
                out[(slug, ep.url)] = Intent(slug=slug, url=ep.url,
                                             method=ep.method, priority=2)
        return out


class Worker:
    """Claims one intent, runs it through the gate + hunter, writes back."""

    def __init__(self, engagement, engine: EvidenceEngine, assets: AssetGraph,
                 exploration: ExplorationGraph, gate: ApprovalGate, goal_node_id: str):
        self.engagement = engagement
        self.engine = engine
        self.assets = assets
        self.exploration = exploration
        self.gate = gate
        self.goal_node_id = goal_node_id

    def run(self, intent: Intent) -> dict:
        # asset for this url
        asset = self.assets.add_url(intent.url)
        intent.asset_id = asset.asset_id

        # INTENT node + anchor + spawns edge
        inode = self.exploration.add_node(NodeType.INTENT, f"{intent.slug} on {intent.url}",
                                          {"slug": intent.slug, "url": intent.url})
        self.exploration.anchor(inode.node_id, asset.asset_id)
        self.exploration.add_edge(self.goal_node_id, inode.node_id, EdgeType.SPAWNS)
        intent.intent_id = inode.node_id

        # approval gate (safety brake)
        decision = self.gate.evaluate_http(intent.method, intent.url, intent.slug)
        if decision.decision != Decision.ALLOW:
            intent.status = "blocked"
            hint = self.exploration.add_node(
                NodeType.HINT, f"needs approval: {intent.slug} ({decision.decision.value})",
                {"reasons": decision.reasons, "risk": decision.risk.value})
            self.exploration.anchor(hint.node_id, asset.asset_id)
            return {"status": "blocked", "reason": decision.reasons}

        # multistep hunters cannot auto-run; flag for the Burp path
        hunter_cls = resolve_hunter(intent.slug)
        if getattr(hunter_cls, "requires_multistep", False):
            intent.status = "skipped"
            self.exploration.add_node(NodeType.HINT, f"multistep: {intent.slug} needs Burp path",
                                      {"url": intent.url})
            self.assets.mark_tested(asset.asset_id)
            return {"status": "skipped", "reason": "multistep"}

        # execute the hunter
        finding = None
        try:
            finding = hunter_cls(self.engagement, self.engine).hunt(intent.url)
        except Exception as e:
            self.exploration.add_node(NodeType.FACT, f"{intent.slug} errored", {"error": str(e)})
        self.assets.mark_tested(asset.asset_id)

        # write-back
        if finding is not None:
            fnode = self.exploration.add_node(
                NodeType.FINDING, finding.title,
                {"finding_id": finding.finding_id, "severity": finding.severity.value,
                 "vuln_class": finding.vuln_class})
            self.exploration.anchor(fnode.node_id, asset.asset_id)
            self.exploration.add_edge(inode.node_id, fnode.node_id, EdgeType.PROVES)
            intent.status = "done"
            return {"status": "finding", "finding": finding}
        else:
            fact = self.exploration.add_node(NodeType.FACT, f"no {intent.slug} on {intent.url}")
            self.exploration.anchor(fact.node_id, asset.asset_id)
            self.exploration.add_edge(inode.node_id, fact.node_id, EdgeType.YIELDS)
            intent.status = "done"
            return {"status": "clear"}


class AutonomousEngine:
    def __init__(self, engagement, transport=None, evidence_root=None,
                 gate: ApprovalGate | None = None, learn_store=None, budget: Budget | None = None,
                 auth_context=None):
        from core.paths import EVIDENCE_ROOT
        self.engagement = engagement
        self.transport = transport or DirectHTTPTransport()
        evidence_root = evidence_root or str(EVIDENCE_ROOT)
        self.engine = EvidenceEngine(evidence_root, transport=self.transport)
        self.evidence_root = evidence_root
        self.assets = AssetGraph()
        self.exploration = ExplorationGraph()
        self.gate = gate or ApprovalGate(engagement=engagement)
        self.planner = Planner(learn_store=learn_store)
        self.budget = budget or Budget()
        self.surface = SurfaceBuilder(engagement)
        self.auth_context = auth_context            # grey-box: 1–2 accounts
        # shared chain memory (facts + traces) across workers/steps
        from autonomy.chains import FactStore, TraceStore
        self.facts = FactStore()
        self.traces = TraceStore()
        # unified deep-analysis layer (DOM-XSS, graphql, oauth, saml, ws, biz-logic)
        from autonomy.deep import DeepAnalyzer
        self.deep = DeepAnalyzer()

    def deep_scan_graphql(self, url: str) -> None:
        """Send an introspection probe to a GraphQL endpoint and feed the deep
        analyzer (batching/alias/field-authz are driven by the agent)."""
        from engines.evidence import HTTPRequest
        from hunters.graphql_deep import INTROSPECTION
        try:
            resp = self.transport.send(HTTPRequest(
                "POST", url, {"Content-Type": "application/json"}, body=INTROSPECTION))
            self.deep.from_graphql(url, introspection_resp=resp.body or "")
        except Exception:
            pass

    def deep_scan_js(self, js: str, url: str = "") -> None:
        self.deep.from_js(js, url)

    def classify(self, seed_url: str) -> str:
        """Fetch one seed and classify: 'api' (JSON) | 'html' | 'unknown'."""
        from engines.evidence import HTTPRequest
        try:
            resp = self.transport.send(HTTPRequest("GET", seed_url, {}))
        except Exception:
            return "unknown"
        ct = {k.lower(): v for k, v in resp.headers.items()}.get("content-type", "").lower()
        body = (resp.body or "").lstrip()
        if "json" in ct or body[:1] in ("{", "["):
            return "api"
        if "html" in ct or body[:1] == "<":
            return "html"
        return "unknown"

    def run_greybox(self, object_urls, owner="A", other="B", owner_marker=None) -> list:
        """Two-account BOLA pass over candidate object URLs (if a 2-account auth
        context is present). Findings are written into the exploration graph."""
        if self.auth_context is None or len(self.auth_context.names()) < 2:
            return []
        from authctx.bola import CrossAccountTester
        from graph.model import NodeType
        tester = CrossAccountTester(self.engagement, self.auth_context,
                                    inner_transport=self.transport,
                                    evidence_root=self.evidence_root)
        found = []
        for url in object_urls:
            try:
                f = tester.test_object(url, owner=owner, other=other, owner_marker=owner_marker)
            except Exception:
                f = None
            if f is not None:
                found.append(f)
                asset = self.assets.add_url(url)
                fn = self.exploration.add_node(NodeType.FINDING, f.title,
                                               {"vuln_class": f.vuln_class})
                self.exploration.anchor(fn.node_id, asset.asset_id)
        return found

    def run_chain(self, chain, base_url: str, flag_platform: str | None = None):
        """Run a multi-step attack chain (todolist) sharing the engine's memory.

        A step fires only when its prerequisite facts exist; facts flow forward
        by name. Findings/flags are written back into the exploration graph.
        """
        from autonomy.chains import ChainRunner
        from graph.model import NodeType, EdgeType
        runner = ChainRunner(self.engagement, base_url, transport=self.engine.transport,
                             facts=self.facts, traces=self.traces,
                             flag_platform=flag_platform, gate=self.gate)
        goal = self.exploration.add_node(NodeType.GOAL, f"chain: {chain.name}")
        res = runner.run(chain)
        for step_name in res.steps_run:
            fnode = self.exploration.add_node(NodeType.FACT, f"chain step: {step_name}")
            self.exploration.add_edge(goal.node_id, fnode.node_id, EdgeType.YIELDS)
        for fd in res.findings:
            self.exploration.add_node(NodeType.FINDING, f"{fd['vuln_class']} via {fd['step']}",
                                      {"url": fd["url"]})
        return res

    def seed(self, goal: str, seed_urls) -> str:
        goal_node = self.exploration.add_node(NodeType.GOAL, goal)
        for u in seed_urls:
            self.assets.add_url(u)
            self.surface.add_url(u, source="seed")
        return goal_node.node_id

    def run(self, goal: str, seed_urls) -> EngineResult:
        goal_id = self.seed(goal, seed_urls)
        worker = Worker(self.engagement, self.engine, self.assets, self.exploration,
                        self.gate, goal_id)
        result = EngineResult(goal=goal)
        covered: set[tuple] = set()

        for _ in range(self.budget.max_rounds):
            result.rounds += 1
            intents = self.planner.plan(self.surface, covered)
            if not intents:
                break                                  # no uncovered direction → done
            dispatched = 0
            for intent in intents:
                if result.intents_run + result.intents_skipped >= self.budget.max_intents:
                    result.notes.append("intent budget reached")
                    break
                covered.add((intent.slug, intent.url))
                outcome = worker.run(intent)
                dispatched += 1
                if outcome["status"] == "finding":
                    result.findings.append(outcome["finding"])
                    result.intents_run += 1
                elif outcome["status"] in ("blocked", "skipped"):
                    result.intents_skipped += 1
                else:
                    result.intents_run += 1
            if dispatched == 0:
                break

        result.coverage = coverage(self.assets, self.exploration)
        return result

    # -- high-level: discover + hunt + grey-box in one call ----------------

    def discover_apis(self, base_url: str):
        """Probe for hidden API versions / shadow endpoints and seed them.

        Returns the ApiMap; discovered endpoints are added to the surface so the
        next run() tests them (this is how /api/v2-style surfaces get covered)."""
        from recon.api_discovery import discover
        amap = discover(self.transport, base_url)
        for ep in amap.endpoints:
            self.assets.add_url(ep["url"])
            self.surface.add_url(ep["url"], source="api-discovery")
        return amap

    def seed_openapi(self, spec, base_url: str = "") -> int:
        """Ingest an OpenAPI/Swagger spec: add its endpoints to the surface so
        the engine tests the documented API. Returns how many were added."""
        from surface.extract import extract_from_openapi
        eps = extract_from_openapi(spec, base_url)
        for ep in eps:
            self.assets.add_url(ep.url)
            self.surface.add_endpoint(ep)
        return len(eps)

    def autopwn(self, goal: str, seed_urls, object_urls=None, owner_marker=None,
                openapi=None):
        """One autonomous pass: classify -> API discovery -> integrated hunt
        (core + extended + JSON-body) -> grey-box BOLA if a 2-account auth
        context is set. Returns (EngineResult, api_map, greybox_findings).

        Give it just a URL and it works; give it an auth_context and it also runs
        the authenticated two-account passes. One flow, no modes."""
        kind = self.classify(seed_urls[0]) if seed_urls else "unknown"
        if openapi is not None:
            self.seed_openapi(openapi, seed_urls[0] if seed_urls else "")
        api_map = None
        if kind == "api":
            api_map = self.discover_apis(seed_urls[0])
        # auto-run deep analysis on discovered GraphQL endpoints
        for ep in (api_map.endpoints if api_map else []):
            if "graphql" in ep["url"].lower():
                self.deep_scan_graphql(ep["url"])
        for u in seed_urls:
            if "graphql" in u.lower():
                self.deep_scan_graphql(u)

        result = self.run(goal, seed_urls)
        for c in self.deep.candidates():          # fold deep candidates into the result graph
            self.exploration.add_node(NodeType.FINDING, f"{c.vuln_class}: {c.detail[:60]}",
                                      {"source": c.source, "cvss": c.cvss})
        greybox = []
        if self.auth_context is not None and len(self.auth_context.names()) >= 2:
            targets = object_urls or [ep["url"] for ep in (api_map.endpoints if api_map else [])]
            greybox = self.run_greybox(targets, owner_marker=owner_marker)
            result.findings.extend(greybox)
        result.notes.append(f"classified={kind}")
        return result, api_map, greybox
