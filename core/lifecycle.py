"""Finding status state machine.

Enforces ALLOWED_TRANSITIONS so a hunter can never jump a candidate straight
to VALIDATED. The path to VALIDATED must pass through captured evidence and
human review — the central guarantee Omnitrix adds over ARGUS.
"""
from __future__ import annotations

from schemas.engagement import (
    Finding,
    FindingStatus,
    ALLOWED_TRANSITIONS,
    now,
)


class TransitionError(Exception):
    pass


def transition(finding: Finding, to: FindingStatus, reason: str = "") -> Finding:
    current = finding.status
    if to == current:
        return finding
    allowed = ALLOWED_TRANSITIONS.get(current, set())
    if to not in allowed:
        raise TransitionError(
            f"illegal transition {current.value} -> {to.value} "
            f"(finding {finding.finding_id}); allowed: "
            f"{sorted(s.value for s in allowed)}"
        )
    finding.status = to
    finding.updated_at = now()
    if reason:
        finding.description = (finding.description + f"\n[{to.value}] {reason}").strip()
    return finding
