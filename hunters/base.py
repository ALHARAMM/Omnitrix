"""Base hunter contract.

Flow every hunter follows:
  1. gate()        — compliance + scope BEFORE any active request
  2. probe()       — send minimal request(s) via EvidenceEngine (auto SHA-256 + redaction)
  3. evaluate()    — produce a NON-authoritative verdict_signal
  4. emit()        — create a CANDIDATE finding (never VALIDATED)

A hunter can only ever reach FindingStatus.CANDIDATE. Everything past that is
evidence review + the lifecycle state machine. That boundary is the whole point.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from schemas.engagement import Finding, FindingStatus, Severity, new_id
from core.compliance import gate, proof_ceiling
from core.scope import assert_in_scope
from engines.evidence import EvidenceEngine, HTTPRequest, HTTPResponse, ExecutionResult


class Hunter(ABC):
    slug: str = ""
    cwe: str = ""
    default_severity: Severity = Severity.MEDIUM
    # Some classes (smuggling, race, blind/OOB RCE) cannot be confirmed from a
    # single autonomous request/response. They set this True and provide a
    # plan() describing the active multi-step Burp path the operator drives.
    requires_multistep: bool = False

    def __init__(self, engagement, engine: EvidenceEngine, state=None):
        self.engagement = engagement
        self.engine = engine
        self.state = state

    def plan(self, target: str) -> list[str]:
        """Operator-facing active confirmation steps (multistep hunters)."""
        return [f"Confirm {self.slug} on {target} via the Burp-MCP path; "
                f"capture the request/response pair with capture_from_pair()."]

    # -- subclasses implement these ---------------------------------------

    @abstractmethod
    def build_probe(self, target: str) -> HTTPRequest:
        """Minimal request that would reveal the flaw if present."""

    @abstractmethod
    def evaluate(self, request: HTTPRequest, response: HTTPResponse) -> Optional[dict]:
        """Return a non-authoritative verdict_signal, or None if no signal."""

    # -- shared machinery -------------------------------------------------

    def hunt(self, target: str) -> Optional[Finding]:
        if self.requires_multistep:
            raise NotImplementedError(
                f"[{self.slug}] needs active multi-step confirmation; "
                f"use plan('{target}') + the Burp-MCP capture_from_pair() path."
            )
        # 1. HARD gate — scope + compliance, before anything leaves the box.
        decision = gate(self.engagement, target, self.slug, active=True)
        if not decision:
            raise PermissionError(
                f"[{self.slug}] blocked: {'; '.join(decision.reasons)}"
            )
        assert_in_scope(self.engagement, target)

        # 2. probe + auto-capture evidence (SHA-256 + redaction on by default).
        request = self.build_probe(target)
        finding_id = new_id()
        result: ExecutionResult = self.engine.execute(
            request, finding_id=finding_id,
            engagement_id=self.engagement.engagement_id,
            strategy=self, state=None,
        )
        if not result.success or result.response is None:
            return None

        # 3. evaluate signal.
        signal = self.evaluate(result.request, result.response)
        if not signal or not signal.get("hit"):
            return None

        # 4. emit CANDIDATE finding, attach the captured evidence pair.
        return self._emit(finding_id, target, signal, result.evidence)

    def _emit(self, finding_id: str, target: str, signal: dict, evidence) -> Finding:
        finding = Finding(
            finding_id=finding_id,
            engagement_id=self.engagement.engagement_id,
            title=signal.get("title", f"{self.slug} candidate on {target}"),
            vuln_class=self.slug, cwe=self.cwe,
            severity=signal.get("severity", self.default_severity),
            status=FindingStatus.CANDIDATE, target=target,
            description=signal.get("detail", ""),
            hunter=self.__class__.__name__,
            proof_signal=str(signal),
            evidence=evidence,
        )
        finding.description += f"\n[proof-ceiling] {proof_ceiling(self.slug)}"
        if self.state is not None:
            self.state.add_finding(finding)
        return finding

    # -- Burp-MCP path (works for autonomous AND multi-step hunters) -------

    def send_spec(self, target: str) -> dict:
        """Arg dict for the Burp MCP send tools — hand build_probe() to Burp
        instead of sending it ourselves. Scope is still asserted first."""
        assert_in_scope(self.engagement, target)
        from adapters.burp import build_send_spec
        return build_send_spec(self.build_probe(target))

    def from_burp_pair(self, raw_request: str, raw_response: str, target: str,
                       signal: Optional[dict] = None) -> Optional[Finding]:
        """Emit a CANDIDATE from a request/response pair captured via Burp.

        This is how the 5 multi-step hunters (ssrf/smuggling/race/rce/...) and
        any Burp-driven run reach a finding: the operator/Claude confirms to the
        proof ceiling, captures the proving pair, and hands it here. Evidence is
        sealed (SHA-256) and credential-redacted on persistence, exactly like
        the autonomous path.
        """
        decision = gate(self.engagement, target, self.slug, active=True)
        if not decision:
            raise PermissionError(f"[{self.slug}] blocked: {'; '.join(decision.reasons)}")
        assert_in_scope(self.engagement, target)
        from adapters.burp import capture_via_burp
        finding_id = new_id()
        result = capture_via_burp(
            self.engine, raw_request, raw_response,
            finding_id=finding_id, engagement_id=self.engagement.engagement_id,
            state=None, strategy_name=self.__class__.__name__,
        )
        if not result.success:
            return None
        sig = signal or {"hit": True,
                         "title": f"{self.slug} confirmed via Burp on {target}",
                         "detail": "Confirmed to the proof ceiling; pair captured "
                                   "from Burp.", "severity": self.default_severity}
        return self._emit(finding_id, target, sig, result.evidence)
