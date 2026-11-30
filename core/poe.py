"""Proof-of-Evidence (POE) + verbatim-quote verification (ARTEX-inspired).

A finding is only as strong as the evidence that proves it. `verify_finding`
confirms that every verbatim `evidence_quote` on a finding ACTUALLY appears in
one of its bound, integrity-valid evidence artifacts, then assigns:

  verification_status:  verified | unverified | refuted
  poe_level:            confirmed | supporting | circumstantial | none

- confirmed    : all quotes found in PRIMARY evidence (HTTP req/resp, terminal, file)
- supporting   : all quotes found, but only in supplementary evidence (screenshot…)
- circumstantial: finding has evidence but declares no quotes to check
- none         : no evidence
- refuted      : a declared quote is NOT present anywhere → the claim isn't backed

This makes "verified" mean something checkable, exactly like ARTEX's POE model.
"""
from __future__ import annotations

from pathlib import Path

from schemas.engagement import Finding
from core.review import PRIMARY_EVIDENCE_TYPES


def _artifact_text(ev) -> str:
    try:
        return Path(ev.artifact_path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def verify_finding(finding: Finding) -> dict:
    """Check quotes against bound evidence; set status + POE on the finding."""
    if not finding.evidence:
        finding.verification_status = "unverified"
        finding.poe_level = "none"
        return {"finding_id": finding.finding_id, "status": "unverified",
                "poe": "none", "missing_quotes": list(finding.evidence_quotes)}

    # read each artifact once
    texts = [(ev, _artifact_text(ev)) for ev in finding.evidence]
    primary_texts = [t for ev, t in texts if ev.evidence_type in PRIMARY_EVIDENCE_TYPES]
    all_texts = [t for _, t in texts]

    quotes = [q for q in finding.evidence_quotes if q]
    if not quotes:
        # evidence exists but nothing to verify against → circumstantial
        finding.verification_status = "unverified"
        finding.poe_level = "circumstantial"
        return {"finding_id": finding.finding_id, "status": "unverified",
                "poe": "circumstantial", "missing_quotes": []}

    missing = [q for q in quotes if not any(q in t for t in all_texts)]
    if missing:
        finding.verification_status = "refuted"
        finding.poe_level = "none"
        return {"finding_id": finding.finding_id, "status": "refuted",
                "poe": "none", "missing_quotes": missing}

    in_primary = all(any(q in t for t in primary_texts) for q in quotes)
    finding.verification_status = "verified"
    finding.poe_level = "confirmed" if in_primary else "supporting"
    return {"finding_id": finding.finding_id, "status": "verified",
            "poe": finding.poe_level, "missing_quotes": []}


def verify_all(findings) -> dict:
    results = [verify_finding(f) for f in findings]
    return {"verified": sum(1 for r in results if r["status"] == "verified"),
            "refuted": sum(1 for r in results if r["status"] == "refuted"),
            "unverified": sum(1 for r in results if r["status"] == "unverified"),
            "details": results}
