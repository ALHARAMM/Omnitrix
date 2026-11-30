"""Canonical data models for Omnitrix.

Merged backbone: the engineering discipline of offensive-agent (typed
schemas, a real finding lifecycle, integrity-bearing evidence) carrying the
breadth of ARGUS (many autonomous web-vuln hunters + recon).

Pure stdlib, so the whole model imports and runs headless / in CI with no
third-party dependency.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FindingStatus(str, Enum):
    """Lifecycle state machine. A hunter can only CREATE a candidate; moving
    toward VALIDATED requires integrity-valid evidence and human review."""
    CANDIDATE = "candidate"          # hunter emitted a signal
    TRIAGED = "triaged"              # dedup + scope + ownership passed
    EVIDENCE_CAPTURED = "evidence_captured"  # HTTP PoC persisted
    UNDER_REVIEW = "under_review"    # operator reviewing evidence
    VALIDATED = "validated"          # confirmed, reportable
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"


# Allowed transitions. Anything not listed is rejected by core.lifecycle.
ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.CANDIDATE: {FindingStatus.TRIAGED, FindingStatus.FALSE_POSITIVE,
                              FindingStatus.DUPLICATE},
    FindingStatus.TRIAGED: {FindingStatus.EVIDENCE_CAPTURED, FindingStatus.FALSE_POSITIVE,
                            FindingStatus.DUPLICATE},
    FindingStatus.EVIDENCE_CAPTURED: {FindingStatus.UNDER_REVIEW, FindingStatus.FALSE_POSITIVE},
    FindingStatus.UNDER_REVIEW: {FindingStatus.VALIDATED, FindingStatus.FALSE_POSITIVE,
                                 FindingStatus.EVIDENCE_CAPTURED},
    FindingStatus.VALIDATED: {FindingStatus.FALSE_POSITIVE},
    FindingStatus.FALSE_POSITIVE: set(),
    FindingStatus.DUPLICATE: set(),
}


class EvidenceType(str, Enum):
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    TERMINAL_OUTPUT = "terminal_output"
    FILE = "file"
    SCREENSHOT = "screenshot"      # supplementary only
    VIDEO = "video"               # supplementary only


class ReviewStatus(str, Enum):
    PENDING = "pending"
    REVIEWED_SUPPORTING = "reviewed_supporting"
    REVIEWED_INSUFFICIENT = "reviewed_insufficient"
    REDACTION_REQUIRED = "redaction_required"


# --------------------------------------------------------------------------
# Dataclasses
# --------------------------------------------------------------------------

@dataclass
class Evidence:
    evidence_id: str = field(default_factory=new_id)
    finding_id: str = ""
    engagement_id: str = ""
    evidence_type: EvidenceType = EvidenceType.HTTP_RESPONSE
    artifact_path: str = ""
    metadata_path: str = ""
    source: str = ""
    captured_at: str = field(default_factory=now)
    sha256: str = ""
    review_status: ReviewStatus = ReviewStatus.PENDING
    redaction_status: str = "not-performed"
    capture_context: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence_type"] = self.evidence_type.value
        d["review_status"] = self.review_status.value
        return d


@dataclass
class Finding:
    finding_id: str = field(default_factory=new_id)
    engagement_id: str = ""
    title: str = ""
    vuln_class: str = ""            # e.g. "xss", "idor", "cors"
    cwe: str = ""
    severity: Severity = Severity.INFORMATIONAL
    status: FindingStatus = FindingStatus.CANDIDATE
    target: str = ""               # the in-scope asset/URL
    description: str = ""
    hunter: str = ""               # which hunter emitted it
    proof_signal: str = ""         # non-authoritative hunter signal
    evidence: list[Evidence] = field(default_factory=list)
    # POE / verification (ARTEX-inspired): verbatim substrings that must appear
    # in the bound evidence for this finding to be "verified"; the level + status
    # are computed by core.poe.verify_finding, not set by a hunter.
    evidence_quotes: list[str] = field(default_factory=list)
    poe_level: str = "none"              # none | circumstantial | supporting | confirmed
    verification_status: str = "unverified"   # unverified | verified | refuted
    created_at: str = field(default_factory=now)
    updated_at: str = field(default_factory=now)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        d["evidence"] = [e.to_dict() for e in self.evidence]
        return d


@dataclass
class Task:
    task_id: str = field(default_factory=new_id)
    engagement_id: str = ""
    hunter: str = ""
    description: str = ""
    target: str = ""
    status: str = "pending"


@dataclass
class Engagement:
    engagement_id: str = field(default_factory=new_id)
    name: str = ""
    platform: str = ""             # hackerone | bugcrowd | intigriti | client
    scope_in: list[str] = field(default_factory=list)
    scope_out: list[str] = field(default_factory=list)
    # "bugbounty" (default, proof-ceiling enforced) | "ctf" (flag capture allowed
    # on authorized labs only — see ctf.compliance).
    engagement_type: str = "bugbounty"
    # Operator attestation that a CTF target not on the lab allowlist is an
    # authorized, intentionally-vulnerable lab. Ignored outside CTF mode.
    ctf_authorized: bool = False
    # ARGUS-style compliance flags, now first-class typed data.
    automated_tools_allowed: bool = False
    explicit_scanner_ban: bool = False
    rate_limit_cap_rps: int = 5
    safe_harbor: bool = False
    findings: list[Finding] = field(default_factory=list)
    created_at: str = field(default_factory=now)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d
