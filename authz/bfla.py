"""BFLA — Broken Function Level Authorization (two-account, function-level).

Distinct from BOLA: BFLA is about privileged FUNCTIONS (admin endpoints/actions),
not individual objects. A low-privilege account must not be able to invoke an
admin-only function. The tester calls a function as the low-priv account and,
optionally, as a privileged control account to confirm the function is real.

Safety: a state-changing method (POST/PUT/PATCH/DELETE) is only sent when the
caller passes `allow_mutating=True` (an admin `deleteUser` is not a thing to
fire by default). Read/enumeration admin endpoints (GET) are the safe default.
Proof ceiling: confirm access to ONE privileged function, then stop.
"""
from __future__ import annotations

from typing import Optional

from schemas.engagement import Finding, FindingStatus, Severity, new_id
from engines.evidence import EvidenceEngine, HTTPRequest, DirectHTTPTransport
from core.scope import assert_in_scope
from core.compliance import proof_ceiling

_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


class BFLATester:
    def __init__(self, engagement, auth_ctx, inner_transport=None,
                 evidence_root=None, state=None):
        from core.paths import EVIDENCE_ROOT
        self.engagement = engagement
        self.auth = auth_ctx
        self.inner = inner_transport or DirectHTTPTransport()
        self.engine = EvidenceEngine(evidence_root or str(EVIDENCE_ROOT), transport=self.inner)
        self.state = state

    def _send_as(self, account, method, url, body):
        req = HTTPRequest(method, url, dict(account.headers), body)
        return req, self.inner.send(req)

    def test_function(self, method: str, url: str, low: str = "B",
                      privileged: Optional[str] = None, body: str = "",
                      allow_mutating: bool = False) -> Optional[Finding]:
        method = method.upper()
        assert_in_scope(self.engagement, url)
        acc_low = self.auth.get(low)
        if acc_low is None:
            raise ValueError(f"account '{low}' not in auth context")
        if method in _MUTATING and not allow_mutating:
            raise PermissionError(
                f"{method} is state-changing; pass allow_mutating=True to test it")

        req_low, resp_low = self._send_as(acc_low, method, url, body)
        low_ok = 200 <= resp_low.status_code < 300
        if not low_ok:
            return None                             # properly denied → secure

        # optional control: the privileged account should succeed (proves the
        # function exists and is admin-only), strengthening the finding.
        control = ""
        if privileged and self.auth.get(privileged):
            _, resp_adm = self._send_as(self.auth.get(privileged), method, url, body)
            if not (200 <= resp_adm.status_code < 300):
                return None                         # even admin can't → not a real function
            control = f"; privileged '{privileged}' also 2xx (function confirmed admin-level)"

        finding_id = new_id()
        res = self.engine.capture_from_pair(req_low, resp_low, finding_id,
                                            self.engagement.engagement_id, source="bfla")
        finding = Finding(
            finding_id=finding_id, engagement_id=self.engagement.engagement_id,
            title=f"BFLA: '{low}' invoked a privileged function ({method} {url})",
            vuln_class="access-control", cwe="CWE-285", severity=Severity.HIGH,
            status=FindingStatus.CANDIDATE, target=url,
            description=(f"Low-privilege account '{low}' received "
                         f"{resp_low.status_code} on a privileged function{control}."),
            hunter="BFLATester",
            proof_signal=f"low={resp_low.status_code}",
            evidence=res.evidence,
        )
        finding.description += f"\n[proof-ceiling] {proof_ceiling('access-control')}"
        if self.state is not None:
            self.state.add_finding(finding)
        return finding
