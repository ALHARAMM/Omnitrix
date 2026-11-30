---
name: omnitrix-compliance
description: Shared compliance gate + proof-only rules for every Omnitrix active operation. Read at Step 0 of any hunt and re-check before every active request. Defines the per-engagement gate, the always-off list, and the confirm-don't-exploit proof ceiling.
---

# Omnitrix compliance gate

Every active operation passes `core.compliance.gate(engagement, target, vuln_class)`
BEFORE anything leaves the box. This skill is the human-readable contract behind it.

## Hard gate (refuse if any fails)
- Target is out of the engagement's `scope_in` (or matches `scope_out`).
- `automated_tools_allowed` is false (passive only).
- `explicit_scanner_ban` is set.
- No `safe_harbor` on the engagement.

## Always off (regardless of flags)
Denial-of-service, brute force, destructive mutations, data exfiltration beyond
proof, attacking real users. (`core.compliance.ALWAYS_OFF`)

## Proof ceiling — confirm, then STOP
`core.compliance.proof_ceiling(vuln_class)` is the machine-readable stop line.
Confirm the vuln, capture ONE evidence pair, stop. Never weaponize. Examples:
- IDOR/access-control: read ONE adjacent object; never enumerate.
- XSS: `alert(document.domain)` in your own session only.
- SQLi: boolean-diff / time-delay / `version()` — never dump tables.
- SSRF: OOB callback / reachability proof — never extract cloud creds.
- RCE: single `id`/`hostname` — never a reverse shell.

## Evidence & credentials
- Evidence is sealed (SHA-256 + sidecar) and credential-redacted on persistence
  by `engines.evidence` — redaction is ON by default; never disable it.
- A hunter emits only `CANDIDATE`. The path to `VALIDATED` runs through human
  evidence review and the lifecycle state machine. Nothing is auto-submitted.

## Multi-step classes
`ssrf, smuggling, race, rce` set `requires_multistep=True`: `hunt()` refuses
autonomous confirmation. Drive them with `plan(target)` + the Burp-MCP path
(`adapters/burp`), confirm to the ceiling, then `from_burp_pair(...)`.
