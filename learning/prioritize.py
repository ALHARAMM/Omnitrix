"""Feed the learning loop back into hunting.

Given a surface hunt plan and the rule store, boost classes with usable
DISCOVERY rules and demote classes with usable FILTER rules, then re-sort.
Only rules that pass the regression precheck (active, confidence floor, not
failing) move the needle — stale/retracted/low-confidence rules are ignored.
"""
from __future__ import annotations

from learning.model import RuleKind, RANK, Confidence
from learning.store import RuleStore


def class_adjustment(store: RuleStore, vuln_class: str,
                     min_confidence: Confidence = Confidence.MEDIUM) -> tuple[int, list[str]]:
    """Net priority delta for a class + the rule ids that justified it."""
    delta, why = 0, []
    for r in store.for_class(vuln_class):
        if not store.precheck(r.rule_id, min_confidence)["usable"]:
            continue
        weight = RANK[r.confidence] + 1          # medium=+2, high=+3
        if r.kind == RuleKind.DISCOVERY:
            delta += weight
            why.append(f"+{weight} {r.rule_id} ({r.confidence.value} discovery)")
        else:  # FILTER
            delta -= weight
            why.append(f"-{weight} {r.rule_id} ({r.confidence.value} filter)")
    return delta, why


def prioritize_plan(store: RuleStore, hunt_plan: dict,
                    min_confidence: Confidence = Confidence.MEDIUM) -> dict:
    """Return a new hunt plan with learning-adjusted priorities + rationale."""
    def adjust(jobs):
        out = []
        for job in jobs:
            delta, why = class_adjustment(store, job["slug"], min_confidence)
            nj = dict(job)
            nj["base_priority"] = job.get("priority", 1)
            nj["priority"] = nj["base_priority"] + delta
            nj["learning_delta"] = delta
            if why:
                nj["learning"] = why
            out.append(nj)
        return sorted(out, key=lambda d: (-d["priority"], d["slug"]))

    return {"autonomous": adjust(hunt_plan.get("autonomous", [])),
            "multistep": adjust(hunt_plan.get("multistep", [])),
            "counts": hunt_plan.get("counts", {})}


def rank_classes(store: RuleStore, slugs,
                 min_confidence: Confidence = Confidence.MEDIUM) -> list[tuple[str, int]]:
    """Rank bare class slugs by learned adjustment (desc)."""
    ranked = [(s, class_adjustment(store, s, min_confidence)[0]) for s in slugs]
    return sorted(ranked, key=lambda t: (-t[1], t[0]))
