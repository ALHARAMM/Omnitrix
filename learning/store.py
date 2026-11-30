"""RuleStore — persistent learned rules with the regression/stale gate.

Merges ARGUS's rules.json (provenance + confidence tiers, falsified rules kept
disabled) with offensive-agent's regression precheck (confidence floor +
failure-rate auto-stale). Atomic JSON writes.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from learning.model import Rule, RuleKind, RuleStatus, Confidence, RANK, _now


class RuleStore:
    def __init__(self, path: Path | str = "memory/rules.json"):
        self.path = Path(path)
        self.rules: dict[str, Rule] = {}

    # -- persistence ------------------------------------------------------

    def load(self) -> "RuleStore":
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            for d in data.get("rules", []):
                r = Rule.from_dict(d)
                self.rules[r.rule_id] = r
        return self

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"rules": [r.to_dict() for r in self.rules.values()]}, indent=2)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # -- CRUD -------------------------------------------------------------

    def add(self, rule: Rule) -> Rule:
        self.rules[rule.rule_id] = rule
        return rule

    def get(self, rule_id: str) -> Rule | None:
        return self.rules.get(rule_id)

    def active(self) -> list[Rule]:
        return [r for r in self.rules.values() if r.status == RuleStatus.ACTIVE]

    def for_class(self, vuln_class: str, kind: RuleKind | None = None) -> list[Rule]:
        out = [r for r in self.active() if r.vuln_class == vuln_class]
        if kind is not None:
            out = [r for r in out if r.kind == kind]
        return out

    # -- regression / stale gate -----------------------------------------

    def record_application(self, rule_id: str, succeeded: bool) -> Rule | None:
        r = self.rules.get(rule_id)
        if r is None:
            return None
        r.times_applied += 1
        if succeeded:
            r.times_validated += 1
        else:
            r.times_failed += 1
        r.updated_at = _now()
        # auto-stale: enough evidence AND it fails more than half the time
        if r.times_applied >= 3 and r.times_failed / r.times_applied > 0.5:
            self.mark_stale(rule_id, f"Failed {r.times_failed}/{r.times_applied} applications")
        return r

    def mark_stale(self, rule_id: str, reason: str) -> None:
        r = self.rules.get(rule_id)
        if r and r.status == RuleStatus.ACTIVE:
            r.status = RuleStatus.STALE
            r.reason = reason
            r.updated_at = _now()

    def retract(self, rule_id: str, reason: str) -> None:
        """Operator/ground-truth falsification — disabled, not deleted."""
        r = self.rules.get(rule_id)
        if r:
            r.status = RuleStatus.RETRACTED
            r.reason = reason
            r.updated_at = _now()

    def precheck(self, rule_id: str, min_confidence: Confidence = Confidence.MEDIUM) -> dict:
        """Should this rule be used at all? (offensive-agent regression logic)."""
        r = self.rules.get(rule_id)
        if r is None:
            return {"usable": False, "reason": "not found"}
        if r.status != RuleStatus.ACTIVE:
            return {"usable": False, "reason": f"rule is {r.status.value}"}
        if RANK[r.confidence] < RANK[min_confidence]:
            return {"usable": False, "reason": f"confidence too low: {r.confidence.value}"}
        if r.times_applied >= 3 and r.times_failed / r.times_applied > 0.4:
            return {"usable": False,
                    "reason": f"high failure rate {r.times_failed}/{r.times_applied}"}
        return {"usable": True, "confidence": r.confidence.value,
                "track_record": f"{r.times_validated} validated, {r.times_failed} failed "
                                f"of {r.times_applied}"}

    def health(self) -> dict:
        kinds = {k.value: 0 for k in RuleKind}
        statuses = {s.value: 0 for s in RuleStatus}
        conf = {c.value: 0 for c in Confidence}
        for r in self.rules.values():
            kinds[r.kind.value] += 1
            statuses[r.status.value] += 1
            conf[r.confidence.value] += 1
        return {"total": len(self.rules), "by_kind": kinds,
                "by_status": statuses, "by_confidence": conf}
