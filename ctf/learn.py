"""Feed solved CTF techniques into the learning loop.

Solving a lab is ground truth: the vuln class demonstrably paid off, and the
WINNING technique (POST-body XSS, path IDOR, path SQLi) is worth prioritizing.
Each distinct (vuln_class, technique) that produced a flag becomes a
HIGH-confidence discovery rule, so future hunt plans test those first.
"""
from __future__ import annotations

from learning.model import Rule, RuleKind, Confidence
from learning.store import RuleStore
from ctf.model import CTFResult


def learn_from_result(store: RuleStore, result: CTFResult) -> list[Rule]:
    added: list[Rule] = []
    # one rule per distinct (vuln_class, technique) that yielded a flag
    pairs = {(f.vuln_class, f.technique) for f in result.flags}
    for vuln_class, technique in sorted(pairs):
        # don't duplicate an existing high-confidence discovery rule for the class
        existing = [r for r in store.for_class(vuln_class, RuleKind.DISCOVERY)
                    if technique in r.title]
        if existing:
            store.record_application(existing[0].rule_id, succeeded=True)
            continue
        rule = store.add(Rule(
            kind=RuleKind.DISCOVERY, vuln_class=vuln_class,
            category="effective_technique", confidence=Confidence.HIGH,
            title=f"{vuln_class} solvable via '{technique}' (CTF-proven)",
            provenance=f"ctf-solve:{result.target}",
        ))
        store.record_application(rule.rule_id, succeeded=True)
        added.append(rule)
    return added
