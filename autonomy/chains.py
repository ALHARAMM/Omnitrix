"""Attack chains + persistent todolist + shared worker memory (ARTEX-inspired).

Real attack chains are multi-step and ordered: find an endpoint -> register ->
get a token -> use the token to reach another user's data. A step runs only when
its prerequisites — facts produced by earlier steps — are satisfied. Facts flow
forward by name through request templates (`{token}`), and new facts are
extracted from each response.

- `FactStore`  : the shared, named facts a chain accumulates.
- `TraceStore` : every step's observation, searchable by later steps/workers.
- `ChainStep`  : one templated HTTP request + what facts/flags it extracts.
- `ChainRunner`: picks the next READY step, runs it, extracts, repeats until no
  step is ready (todolist semantics). Scope is gated; flags are captured when a
  flag pattern is configured (CTF) and findings emitted when a step proves one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from engines.evidence import HTTPRequest, HTTPResponse, DirectHTTPTransport
from core.approval import ApprovalGate, Decision

_VAR = re.compile(r"\{([a-zA-Z0-9_]+)\}")


@dataclass
class Fact:
    key: str
    value: str
    source: str = ""


class FactStore:
    def __init__(self, seed: dict | None = None):
        self._f: dict[str, Fact] = {}
        for k, v in (seed or {}).items():
            self.set(k, v, "seed")

    def set(self, key: str, value: str, source: str = "") -> None:
        self._f[key] = Fact(key, str(value), source)

    def get(self, key: str) -> str | None:
        f = self._f.get(key)
        return f.value if f else None

    def has(self, key: str) -> bool:
        return key in self._f

    def as_dict(self) -> dict:
        return {k: f.value for k, f in self._f.items()}

    def search(self, substr: str) -> list[Fact]:
        s = substr.lower()
        return [f for f in self._f.values() if s in f.key.lower() or s in f.value.lower()]


class TraceStore:
    """Observations that never became formal facts, reusable by later steps."""
    def __init__(self):
        self._traces: list[dict] = []

    def add(self, source: str, text: str) -> None:
        self._traces.append({"source": source, "text": text[:2000]})

    def search(self, substr: str) -> list[dict]:
        s = substr.lower()
        return [t for t in self._traces if s in t["text"].lower()]

    def all(self) -> list[dict]:
        return list(self._traces)


@dataclass
class ChainStep:
    name: str
    method: str = "GET"
    path: str = ""                        # template, may use {fact}
    headers: dict = field(default_factory=dict)   # values may be templates
    body: str = ""                        # template
    requires: list[str] = field(default_factory=list)  # extra required fact keys
    extract: dict = field(default_factory=dict)   # fact_key -> regex (group 1)
    capture_flags: bool = True
    emits_finding: str = ""               # vuln_class if a successful step proves a vuln
    done: bool = False

    def template_vars(self) -> set[str]:
        blob = self.path + self.body + "".join(self.headers.values())
        return set(_VAR.findall(blob))

    def needed_facts(self) -> set[str]:
        return self.template_vars() | set(self.requires)


@dataclass
class AttackChain:
    name: str
    steps: list[ChainStep]


@dataclass
class ChainResult:
    chain: str
    facts: dict = field(default_factory=dict)
    flags: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    steps_run: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def summary(self) -> dict:
        return {"chain": self.chain, "steps_run": len(self.steps_run),
                "facts": len(self.facts), "flags": len(self.flags),
                "findings": len(self.findings)}


class ChainRunner:
    def __init__(self, engagement, base_url: str, transport=None,
                 facts: FactStore | None = None, traces: TraceStore | None = None,
                 flag_platform: str | None = None, gate: ApprovalGate | None = None):
        self.engagement = engagement
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.transport = transport or DirectHTTPTransport()
        self.facts = facts or FactStore()
        self.traces = traces or TraceStore()
        self.flag_platform = flag_platform
        self.gate = gate or ApprovalGate(engagement=engagement)

    def _resolve(self, template: str) -> str | None:
        """Fill {fact} placeholders; None if any is still missing."""
        missing = [v for v in _VAR.findall(template) if not self.facts.has(v)]
        if missing:
            return None
        return _VAR.sub(lambda m: self.facts.get(m.group(1)) or "", template)

    def _ready(self, step: ChainStep) -> bool:
        if step.done:
            return False
        return all(self.facts.has(k) for k in step.needed_facts())

    def _run_step(self, step: ChainStep, result: ChainResult) -> None:
        path = self._resolve(step.path)
        body = self._resolve(step.body) or ""
        headers = {}
        for k, v in step.headers.items():
            rv = self._resolve(v)
            if rv is None:
                return
            headers[k] = rv
        if path is None:
            return
        url = urljoin(self.base_url, path)

        # scope gate (out-of-scope → refuse the whole step)
        decision = self.gate.evaluate_http(step.method, url, step.emits_finding)
        if decision.decision == Decision.DENY:
            result.notes.append(f"step '{step.name}' denied: {decision.reasons}")
            step.done = True
            return

        req = HTTPRequest(step.method, url, headers, body)
        try:
            resp = self.transport.send(req)
        except Exception as e:
            result.notes.append(f"step '{step.name}' errored: {e}")
            step.done = True
            return

        blob = (resp.body or "") + " " + " ".join(resp.headers.values())
        self.traces.add(step.name, blob)

        # extract facts for later steps
        for key, pattern in step.extract.items():
            m = re.search(pattern, blob)
            if m:
                self.facts.set(key, m.group(1) if m.groups() else m.group(0), step.name)

        # capture flags
        if step.capture_flags:
            from ctf.flag import extract_flags
            for val in extract_flags(blob, self.flag_platform):
                if val not in result.flags:
                    result.flags.append(val)

        # emit a finding if this step proves a vuln
        if step.emits_finding and 200 <= resp.status_code < 300:
            result.findings.append({"vuln_class": step.emits_finding, "step": step.name,
                                    "url": url, "status": resp.status_code})
        result.steps_run.append(step.name)
        step.done = True

    def run(self, chain: AttackChain, max_passes: int | None = None) -> ChainResult:
        result = ChainResult(chain=chain.name)
        passes = max_passes or (len(chain.steps) + 2)
        for _ in range(passes):
            progressed = False
            for step in chain.steps:
                if self._ready(step):
                    self._run_step(step, result)
                    progressed = True
            if not progressed:
                break
        result.facts = self.facts.as_dict()
        blocked = [s.name for s in chain.steps if not s.done]
        if blocked:
            result.notes.append(f"steps never became ready (missing prereqs): {blocked}")
        return result
