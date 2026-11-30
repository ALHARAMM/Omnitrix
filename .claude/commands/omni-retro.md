---
description: Post-engagement retrospective — propose learned rules from the findings (apply-gated).
argument-hint: <engagement-id>
---

Launch the `learning-curator` subagent.

Run `learning.retro.analyze(findings, "<engagement-id>")` and present the
proposed rules (id, kind, class, confidence, rationale). Commit ONLY the
proposals the operator accepts via `learning.retro.apply(store, proposals,
accepted_ids)`, then `store.save()`. Never auto-apply.
