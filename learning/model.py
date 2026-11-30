"""Learning-loop data models.

Confidence tiers (ARGUS):
  * low / medium — self-judged from engagement analysis
  * high         — grounded in external truth (triager verdict or explicit
                   operator policy)

Falsified rules are DISABLED with a reason (status=retracted/stale), never
deleted — they stay as cautionary records.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import uuid


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _rid() -> str:
    return "rule-" + uuid.uuid4().hex[:10]


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


class RuleKind(str, Enum):
    DISCOVERY = "discovery"       # "class X tends to pay off here" -> boost
    FILTER = "filter"             # "class X / this pattern is noise" -> demote


class RuleStatus(str, Enum):
    ACTIVE = "active"
    STALE = "stale"               # auto-disabled by the regression gate
    RETRACTED = "retracted"       # operator/ground-truth falsified


@dataclass
class Rule:
    rule_id: str = field(default_factory=_rid)
    kind: RuleKind = RuleKind.DISCOVERY
    title: str = ""
    vuln_class: str = ""          # registry slug this rule prioritizes, if any
    category: str = ""            # vulnerability_pattern | false_positive | effective_technique | ...
    confidence: Confidence = Confidence.LOW
    provenance: str = ""          # engagement id / "triager-verdict" / "operator-policy"
    status: RuleStatus = RuleStatus.ACTIVE
    times_applied: int = 0
    times_validated: int = 0
    times_failed: int = 0
    reason: str = ""              # why stale/retracted
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["confidence"] = self.confidence.value
        d["status"] = self.status.value
        return d

    @staticmethod
    def from_dict(d: dict) -> "Rule":
        return Rule(
            rule_id=d.get("rule_id", _rid()),
            kind=RuleKind(d.get("kind", "discovery")),
            title=d.get("title", ""),
            vuln_class=d.get("vuln_class", ""),
            category=d.get("category", ""),
            confidence=Confidence(d.get("confidence", "low")),
            provenance=d.get("provenance", ""),
            status=RuleStatus(d.get("status", "active")),
            times_applied=d.get("times_applied", 0),
            times_validated=d.get("times_validated", 0),
            times_failed=d.get("times_failed", 0),
            reason=d.get("reason", ""),
            created_at=d.get("created_at", _now()),
            updated_at=d.get("updated_at", _now()),
        )
