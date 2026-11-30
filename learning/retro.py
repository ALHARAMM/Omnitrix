"""Post-engagement retrospective.

`analyze` reads what an engagement produced (findings + optional dispositions)
and PROPOSES rules — it never writes to the store. `apply` commits the operator-
selected proposals. This mirrors ARGUS's /retro (proposal-then-apply gate).
"""
from __future__ import annotations

from schemas.engagement import FindingStatus
from learning.model import Rule, RuleKind, Confidence
from learning.store import RuleStore


def analyze(findings, engagement_id: str = "") -> list[dict]:
    """Return proposed rule dicts (not applied). Self-judged => low/medium."""
    proposals: list[dict] = []
    by_class: dict[str, dict] = {}
    for f in findings:
        c = by_class.setdefault(f.vuln_class, {"validated": 0, "fp": 0, "total": 0})
        c["total"] += 1
        if f.status == FindingStatus.VALIDATED:
            c["validated"] += 1
        elif f.status == FindingStatus.FALSE_POSITIVE:
            c["fp"] += 1

    pid = 0
    for vuln_class, c in sorted(by_class.items()):
        if c["validated"] >= 1:
            pid += 1
            proposals.append({
                "proposal_id": f"P{pid}", "kind": RuleKind.DISCOVERY.value,
                "vuln_class": vuln_class, "category": "effective_technique",
                "confidence": Confidence.MEDIUM.value if c["validated"] >= 2 else Confidence.LOW.value,
                "title": f"{vuln_class} produced {c['validated']} validated finding(s)",
                "provenance": f"engagement:{engagement_id}",
            })
        if c["fp"] >= 2 and c["validated"] == 0:
            pid += 1
            proposals.append({
                "proposal_id": f"P{pid}", "kind": RuleKind.FILTER.value,
                "vuln_class": vuln_class, "category": "false_positive",
                "confidence": Confidence.LOW.value,
                "title": f"{vuln_class} produced {c['fp']} false positive(s), 0 validated",
                "provenance": f"engagement:{engagement_id}",
            })
    return proposals


def apply(store: RuleStore, proposals: list[dict], accept_ids: list[str]) -> list[Rule]:
    """Commit only the operator-accepted proposals into the store."""
    accepted = []
    wanted = set(accept_ids)
    for p in proposals:
        if p["proposal_id"] not in wanted:
            continue
        rule = store.add(Rule(
            kind=RuleKind(p["kind"]), vuln_class=p["vuln_class"],
            category=p.get("category", ""), confidence=Confidence(p["confidence"]),
            title=p.get("title", ""), provenance=p.get("provenance", ""),
        ))
        accepted.append(rule)
    return accepted
