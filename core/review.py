"""Evidence review + report-readiness gate.

The report is BLOCKED until every reportable finding carries integrity-valid
evidence and all findings are validated or dismissed. This is the hard gate
that turns "proof ceiling" from a prose guideline (ARGUS) into an enforced
engineering boundary (Omnitrix).
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from schemas.engagement import (
    Evidence, EvidenceType, Finding, FindingStatus, ReviewStatus, Severity,
)

PRIMARY_EVIDENCE_TYPES = {
    EvidenceType.HTTP_REQUEST, EvidenceType.HTTP_RESPONSE,
    EvidenceType.TERMINAL_OUTPUT, EvidenceType.FILE,
}
SUPPLEMENTARY_EVIDENCE_TYPES = {EvidenceType.SCREENSHOT, EvidenceType.VIDEO}
EVIDENCE_EXEMPT_SEVERITIES = {Severity.INFORMATIONAL}


def _sha256(path: Path) -> str:
    d = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            d.update(chunk)
    return d.hexdigest()


def check_evidence_completeness(finding: Finding) -> dict:
    exempt = finding.severity in EVIDENCE_EXEMPT_SEVERITIES
    if not finding.evidence:
        complete = exempt
        return {"finding_id": finding.finding_id, "complete": complete,
                "evidence_count": 0, "has_primary_evidence": False,
                "issues": [] if complete else ["No evidence attached"], "notes": []}

    issues, notes = [], []
    types_present = {e.evidence_type for e in finding.evidence}
    has_primary = bool(types_present & PRIMARY_EVIDENCE_TYPES)
    if not has_primary:
        notes.append("Only supplementary evidence present; HTTP request/response recommended")

    for ev in finding.evidence:
        if not ev.artifact_path:
            issues.append(f"Evidence {ev.evidence_id} has no artifact path")
        elif not Path(ev.artifact_path).exists():
            issues.append(f"Evidence {ev.evidence_id} artifact missing: {ev.artifact_path}")
        elif ev.sha256 and _sha256(Path(ev.artifact_path)) != ev.sha256:
            issues.append(f"Evidence {ev.evidence_id} SHA-256 mismatch (tampered?)")
        if not ev.sha256:
            issues.append(f"Evidence {ev.evidence_id} has no integrity hash")
        if ev.finding_id and ev.finding_id != finding.finding_id:
            issues.append(f"Evidence {ev.evidence_id} cross-linked to wrong finding")

    return {"finding_id": finding.finding_id, "complete": not issues,
            "evidence_count": len(finding.evidence), "has_primary_evidence": has_primary,
            "issues": issues, "notes": notes}


def engagement_readiness(findings: list[Finding]) -> dict:
    reportable = [f for f in findings if f.status == FindingStatus.VALIDATED]
    non_reportable = [f for f in findings
                      if f.status not in {FindingStatus.VALIDATED,
                                          FindingStatus.FALSE_POSITIVE,
                                          FindingStatus.DUPLICATE}]
    checks = [check_evidence_completeness(f) for f in reportable]
    incomplete = [c for c in checks if not c["complete"]]
    unreviewed = sum(1 for f in reportable for e in f.evidence
                     if e.review_status == ReviewStatus.PENDING)
    redaction_needed = sum(1 for f in reportable for e in f.evidence
                           if e.review_status == ReviewStatus.REDACTION_REQUIRED)

    blockers = []
    if incomplete:
        blockers.append(f"{len(incomplete)} finding(s) have incomplete evidence")
    if redaction_needed:
        blockers.append(f"{redaction_needed} evidence item(s) need redaction")
    if non_reportable:
        blockers.append(f"{len(non_reportable)} finding(s) not yet validated or resolved")

    return {"ready": not blockers and bool(reportable),
            "reportable_findings": len(reportable), "total_findings": len(findings),
            "unreviewed_evidence": unreviewed, "redaction_needed": redaction_needed,
            "incomplete_evidence": [c["finding_id"] for c in incomplete],
            "blockers": blockers}
