---
description: Render a readiness-gated report (technical or bug-bounty) from VALIDATED findings.
argument-hint: [technical|bounty] [finding-id]
---

Launch the `report-writer` subagent.

1. Build `ReportBuilder` from the engagement's findings (+ recon result if any).
2. Call `.readiness()`. If not ready, report the blockers and STOP.
3. If ready: `technical` -> `.technical_report()`; `bounty <finding-id>` ->
   `.bug_bounty(finding_id)`.
4. Check the integrity appendix for TAMPERED/MISSING artifacts before shipping.

Never render a non-draft report that fails the gate. Never auto-submit.
