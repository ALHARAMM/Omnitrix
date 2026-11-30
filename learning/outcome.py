"""Ingest a disposition (operator or triager verdict) and learn from it.

A disposition grounded in external truth (a triager's verdict) produces a
HIGH-confidence rule; a self-judged one stays low/medium. Positive dispositions
boost a DISCOVERY rule for that vuln class (test it earlier next time); negative
ones boost a FILTER rule (demote / add caution).

Also appends an audit-trail entry so every disposition is traceable.
"""
from __future__ import annotations

import json
from pathlib import Path

from learning.model import Rule, RuleKind, Confidence, _now
from learning.store import RuleStore

# disposition -> (is_positive, grounded_high_confidence)
_POSITIVE = {"validated", "resolved", "triaged", "accepted", "bounty"}
_NEGATIVE = {"duplicate", "not-applicable", "informative", "false_positive", "spam", "out-of-scope"}


def _find_rule(store: RuleStore, vuln_class: str, kind: RuleKind) -> Rule | None:
    for r in store.for_class(vuln_class, kind):
        return r
    return None


def ingest_outcome(store: RuleStore, vuln_class: str, disposition: str,
                   engagement_id: str = "", grounded: bool = True,
                   audit_path: Path | str | None = None) -> Rule:
    """Record a disposition and update/create the matching rule."""
    disp = disposition.lower().strip()
    positive = disp in _POSITIVE
    negative = disp in _NEGATIVE
    kind = RuleKind.DISCOVERY if positive else RuleKind.FILTER
    conf = Confidence.HIGH if grounded else Confidence.MEDIUM

    rule = _find_rule(store, vuln_class, kind)
    if rule is None:
        verb = "pays off" if positive else "tends to be noise"
        rule = store.add(Rule(
            kind=kind, vuln_class=vuln_class,
            title=f"{vuln_class} {verb} ({disp})",
            category="effective_technique" if positive else "false_positive",
            confidence=conf,
            provenance=("triager-verdict" if grounded else f"engagement:{engagement_id}"),
        ))
    else:
        # upgrade confidence if this one is grounded
        if conf == Confidence.HIGH:
            rule.confidence = Confidence.HIGH
            rule.provenance = "triager-verdict"
    # record the application outcome against the rule's own track record
    store.record_application(rule.rule_id, succeeded=positive if kind == RuleKind.DISCOVERY
                             else negative)

    if audit_path is not None:
        p = Path(audit_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        log = []
        if p.exists():
            try:
                log = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                log = []
        log.append({"ts": _now(), "engagement_id": engagement_id,
                    "vuln_class": vuln_class, "disposition": disp,
                    "grounded": grounded, "rule_id": rule.rule_id})
        p.write_text(json.dumps(log, indent=2), encoding="utf-8")
    return rule
