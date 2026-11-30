"""Business-logic analysis engine (Phase 5).

The highest-value, least-automatable class. This engine does NOT guess that an
unusual workflow is a bug. It:
  1. models a workflow as ordered steps with the user-controlled values and the
     state each step changes,
  2. generates concrete, testable HYPOTHESES (price/qty tamper, coupon reuse,
     step-skip / out-of-order, missing ownership, repeatable operation),
  3. flags where expected business behavior is unknown and asks the operator
     instead of inventing an assumption (human-assisted reasoning).

A hypothesis is never a finding — it must be validated with a controlled test
that demonstrates real impact.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# param names that are commonly client-controlled and security-sensitive
_PRICE = re.compile(r"(?i)\b(price|amount|total|cost|subtotal|fee)\b")
_QTY = re.compile(r"(?i)\b(qty|quantity|count|number|units)\b")
_COUPON = re.compile(r"(?i)\b(coupon|promo|voucher|discount|code)\b")
_OWNER = re.compile(r"(?i)\b(user_?id|account|owner|seller|store|tenant|org)\b")
_ROLE = re.compile(r"(?i)\b(role|is_admin|admin|privilege|plan|tier)\b")


@dataclass
class WorkflowStep:
    name: str
    method: str
    path: str
    params: list = field(default_factory=list)    # user-controlled param names
    changes_state: bool = False                   # does it mutate server state?
    sensitive: bool = False                       # money / auth / ownership


@dataclass
class Workflow:
    name: str
    steps: list = field(default_factory=list)


@dataclass
class Hypothesis:
    kind: str                 # price-tamper | qty-tamper | coupon-reuse | step-skip | ...
    step: str
    rationale: str
    test: str                 # what a controlled test would do
    needs_human: bool = False


def analyze(workflow: Workflow) -> list[Hypothesis]:
    hyps: list[Hypothesis] = []
    steps = workflow.steps
    for idx, s in enumerate(steps):
        params = " ".join(s.params)
        if _PRICE.search(params):
            hyps.append(Hypothesis("price-tamper", s.name,
                                   "a price/amount field is client-controlled",
                                   "submit a lower/negative value and check the charged total"))
        if _QTY.search(params):
            hyps.append(Hypothesis("qty-tamper", s.name,
                                   "a quantity field is client-controlled",
                                   "submit 0 / negative / huge and check server validation"))
        if _COUPON.search(params) and s.changes_state:
            hyps.append(Hypothesis("coupon-reuse", s.name,
                                   "a coupon/discount is applied in a state-changing step",
                                   "replay the coupon redemption; check for stacking/reuse",
                                   needs_human=False))
        if _OWNER.search(params):
            hyps.append(Hypothesis("ownership-idor", s.name,
                                   "an owner/account identifier is client-controlled",
                                   "swap the id to another account's object (one adjacent object)"))
        if _ROLE.search(params):
            hyps.append(Hypothesis("priv-esc", s.name,
                                   "a role/privilege field is client-controlled",
                                   "set a higher role and verify it actually takes effect"))
        # step-skip / out-of-order for multi-step sensitive flows
        if s.sensitive and idx > 0:
            prior = steps[idx - 1]
            hyps.append(Hypothesis("step-skip", s.name,
                                   f"sensitive step after '{prior.name}' — prerequisite may be skippable",
                                   f"call {s.method} {s.path} directly without completing '{prior.name}'",
                                   needs_human=True))
        # repeatable state change (race / double-submit)
        if s.changes_state and s.sensitive:
            hyps.append(Hypothesis("repeatable-op", s.name,
                                   "repeatable sensitive state change",
                                   "fire concurrent/duplicate requests; check for double-effect (race)",
                                   needs_human=True))
    # dedupe by (kind, step)
    uniq = {}
    for h in hyps:
        uniq[(h.kind, h.step)] = h
    return list(uniq.values())


def questions_for_operator(hyps: list[Hypothesis]) -> list[str]:
    """When the engine can't know the expected business rule, ask — don't assume."""
    return [f"[{h.step}] {h.kind}: what is the intended business rule here? "
            f"(to validate: {h.test})"
            for h in hyps if h.needs_human]
