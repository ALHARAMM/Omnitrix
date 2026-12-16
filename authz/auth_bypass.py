"""Authentication bypass — a protected resource served without a valid session.

Baseline the resource with a valid session, then request it (1) with NO session
and (2) with an INVALID session. If either still returns the protected content,
authentication is not enforced. Read-only (GET); proof ceiling: confirm one
protected resource is reachable unauthenticated, then stop.
"""
from __future__ import annotations

from typing import Optional

from schemas.engagement import Finding, FindingStatus, Severity, new_id
from engines.evidence import EvidenceEngine, HTTPRequest, DirectHTTPTransport
from core.scope import assert_in_scope
from core.compliance import proof_ceiling


class AuthBypassTester:
    def __init__(self, engagement, inner_transport=None,
                 evidence_root=None, state=None):
        from core.paths import EVIDENCE_ROOT
        self.engagement = engagement
        self.inner = inner_transport or DirectHTTPTransport()
        self.engine = EvidenceEngine(evidence_root or str(EVIDENCE_ROOT), transport=self.inner)
        self.state = state

    def _get(self, url, headers):
        req = HTTPRequest("GET", url, dict(headers))
        return req, self.inner.send(req)

    def test(self, url: str, authed_account, invalid_headers: Optional[dict] = None,
             marker: Optional[str] = None) -> Optional[Finding]:
        assert_in_scope(self.engagement, url)
        _, resp_auth = self._get(url, authed_account.headers)
        if not (200 <= resp_auth.status_code < 300):
            return None                              # no valid baseline

        def leaks(resp) -> bool:
            if not (200 <= resp.status_code < 300):
                return False
            body = resp.body or ""
            if marker:
                return marker in body
            return bool(body) and body == (resp_auth.body or "")

        # (1) no session, (2) invalid session
        probes = {"no-session": {}, "invalid-session": invalid_headers
                  or {k: "invalid" for k in authed_account.headers}}
        for label, headers in probes.items():
            req, resp = self._get(url, headers)
            if leaks(resp):
                finding_id = new_id()
                res = self.engine.capture_from_pair(req, resp, finding_id,
                                                    self.engagement.engagement_id,
                                                    source=f"authbypass-{label}")
                finding = Finding(
                    finding_id=finding_id, engagement_id=self.engagement.engagement_id,
                    title=f"Authentication bypass: protected resource served ({label})",
                    vuln_class="access-control", cwe="CWE-306", severity=Severity.HIGH,
                    status=FindingStatus.CANDIDATE, target=url,
                    description=f"The protected resource returned its content with "
                                f"{label} (status {resp.status_code}).",
                    hunter="AuthBypassTester",
                    proof_signal=f"{label}={resp.status_code}",
                    evidence=res.evidence,
                    evidence_quotes=[marker] if marker else [],
                )
                finding.description += f"\n[proof-ceiling] {proof_ceiling('access-control')}"
                if self.state is not None:
                    self.state.add_finding(finding)
                return finding
        return None
