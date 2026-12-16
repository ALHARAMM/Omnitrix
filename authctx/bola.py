"""Two-account BOLA / IDOR tester (grey-box).

With two authenticated accounts, the decisive test: an object owned by account A
must NOT be readable by account B. The tester fetches ONE object as its owner
(baseline) and as the other account, and flags broken object-level authorization
when the other account reads the same private object.

Proof ceiling (core.compliance): read ONE adjacent object — never enumerate.
Evidence (both exchanges) is sealed; session headers are redacted on persistence,
so the proof is the leaked object body, not the cookies.
"""
from __future__ import annotations

from typing import Optional

from schemas.engagement import Finding, FindingStatus, Severity, new_id
from engines.evidence import EvidenceEngine, HTTPRequest, DirectHTTPTransport
from core.scope import assert_in_scope
from core.compliance import proof_ceiling


class CrossAccountTester:
    def __init__(self, engagement, auth_ctx, inner_transport=None,
                 evidence_root=None, state=None):
        from core.paths import EVIDENCE_ROOT
        self.engagement = engagement
        self.auth = auth_ctx
        self.inner = inner_transport or DirectHTTPTransport()
        self.engine = EvidenceEngine(evidence_root or str(EVIDENCE_ROOT), transport=self.inner)
        self.state = state

    def _send_as(self, account, url):
        req = HTTPRequest("GET", url, dict(account.headers))
        return req, self.inner.send(req)

    def _is_bola(self, resp_owner, resp_other, owner_marker) -> tuple[bool, str]:
        if not (200 <= resp_owner.status_code < 300):
            return False, "owner could not read the object (not a valid baseline)"
        if not (200 <= resp_other.status_code < 300):
            return False, f"other account got {resp_other.status_code} (properly denied)"
        body_o = resp_other.body or ""
        if owner_marker and owner_marker in body_o:
            return True, f"other account's response contains the owner-private marker"
        if body_o and body_o == (resp_owner.body or ""):
            return True, "other account received the owner's exact private object"
        return False, "other account's response does not expose the owner's object"

    def test_object(self, url: str, owner: str = "A", other: str = "B",
                    owner_marker: Optional[str] = None) -> Optional[Finding]:
        acc_owner = self.auth.get(owner)
        acc_other = self.auth.get(other)
        if acc_owner is None or acc_other is None:
            raise ValueError("auth context needs both accounts")
        assert_in_scope(self.engagement, url)

        req_o, resp_o = self._send_as(acc_owner, url)
        req_b, resp_b = self._send_as(acc_other, url)

        hit, reason = self._is_bola(resp_o, resp_b, owner_marker)
        if not hit:
            return None

        finding_id = new_id()
        # seal the PROOF (other account's unauthorized read) + the baseline;
        # both exchanges attach to the finding.
        res_b = self.engine.capture_from_pair(req_b, resp_b, finding_id,
                                              self.engagement.engagement_id, source="bola-other")
        res_o = self.engine.capture_from_pair(req_o, resp_o, finding_id,
                                              self.engagement.engagement_id, source="bola-owner")
        evidence = res_b.evidence + res_o.evidence
        finding = Finding(
            finding_id=finding_id, engagement_id=self.engagement.engagement_id,
            title=f"BOLA/IDOR: account '{other}' reads '{owner}'-owned object",
            vuln_class="idor", cwe="CWE-639", severity=Severity.HIGH,
            status=FindingStatus.CANDIDATE, target=url,
            description=f"Cross-account object access confirmed: {reason}.",
            hunter="CrossAccountTester",
            proof_signal=f"owner={resp_o.status_code}, other={resp_b.status_code}",
            evidence=evidence,
            evidence_quotes=[owner_marker] if owner_marker else [],
        )
        finding.description += f"\n[proof-ceiling] {proof_ceiling('idor')}"
        if self.state is not None:
            self.state.add_finding(finding)
        return finding
