---
description: Record a disposition (triager/operator verdict) into the rule store and audit trail.
argument-hint: <vuln-class> <disposition> [engagement-id]
---

Launch the `learning-curator` subagent.

Run `learning.outcome.ingest_outcome(store, "<vuln-class>", "<disposition>",
engagement_id="<id>", grounded=True, audit_path="memory/submissions.json")`,
then `store.save()`.

Positive dispositions (validated/resolved/triaged/bounty) create/boost a
HIGH-confidence discovery rule; negative ones (duplicate/informative/
false_positive/...) create a filter rule. Report the rule touched + new health.
