# Omnitrix — Claude Code guide

Omnitrix is an **evidence-first, authorized** web-vulnerability platform. Read
this before driving it.

## Golden rules
1. **Authorized + in-scope only.** Every active op passes
   `core.compliance.gate(engagement, target, vuln_class)` first. No scope, no safe
   harbor, scanner ban, or `automated_tools_allowed=false` -> refuse.
2. **Proof ceiling.** Confirm a vuln, capture ONE evidence pair, stop. Never
   enumerate, weaponize, or touch other users' data. See the `omnitrix-compliance`
   skill.
3. **Human-in-the-loop.** Hunters emit only `CANDIDATE`. VALIDATED requires human
   evidence review + the lifecycle state machine. Reports are readiness-gated.
   **Nothing is auto-submitted.**
4. **Never persist credentials.** The evidence engine redacts by default; secrets
   from recon are stored as a redacted preview + SHA-256 fingerprint only.

## Pipeline (layers)
`L0 core` -> `L1 surface + recon` -> `L2 hunters (22)` -> `L3 evidence` ->
`L4 reporting` -> `L5 learning` (reorders the next hunt).

## Slash commands (consolidated — one clear entry point each)
- `/omni-pentest <glob> <seed-urls...>` — autonomous web/API pentest (the `pentest`
  agent): recon → integrated engine (core 22 + extended hunters in ONE run) →
  grey-box → chains → coverage. Real-site mode, proof ceiling.
- `/omni-ctf <lab-url>` — solve an AUTHORIZED CTF/lab & capture flags (`ctf-solver`).
- `/omni-report [technical|bounty] [id]` — readiness-gated report (`report-writer`).
- `/omni-outcome <class> <disposition>` — record a verdict (`learning-curator`).
- `/omni-retro <engagement-id>` — propose learned rules (apply-gated).

Agents: `pentest`, `ctf-solver`, `evidence-reviewer`, `report-writer`,
`learning-curator`. (The old web-hunter / recon-scout / autopentest and their
commands were merged into `pentest` / `/omni-pentest`.)

## One integrated engine (not scattered tools)
`autonomy.AutonomousEngine.run()` dispatches the core 22 hunters AND the extended
set (`hunters.extra_bindings`: nosqli, lfi, ldap, crlf, host-header, mass-assign,
sqli-path) in a SINGLE loop via `resolve_hunter`, writing to the dual-graph.
`eng.classify(url)` tags html vs api; `eng.run_greybox(object_urls, ...)` runs the
two-account BOLA pass; `eng.run_chain(...)` runs ordered multi-step chains. The
`authz` testers (BFLA/JWT/auth-bypass/unicode) and `autonomy.ssrf_chain` are called
by the agent for the cases the loop flags. See `tests/test_integration.py` for the
end-to-end proof.

## Autonomous engine (`autonomy/`)
The planner/worker closed loop: the planner dispatches one intent per uncovered
`(class, url)` (reprioritized by the learning store), a worker runs it through
the `core.approval` gate + the hunter, and writes results into the `graph/`
dual-graph (asset + exploration + anchors + coverage). It loops until no
uncovered direction remains or the `Budget` is spent. Mutating / multi-step
intents the gate doesn't ALLOW are flagged as HINT nodes for the operator —
never auto-fired. Findings stay CANDIDATE; review + report are separate.

**Attack chains (`autonomy/chains.py`)**: for ordered multi-step logic (register
→ login → token → authed IDOR), define an `AttackChain` of templated `ChainStep`s.
Facts flow forward by name (`{token}`); a step fires only when its prerequisite
facts exist (`ChainRunner`), with a shared `FactStore` + `TraceStore`. Run via
`engine.run_chain(chain, base_url, flag_platform=...)`.

## Be adaptive, not scripted (full toolbox)
The agents (`autopentest`, `ctf-solver`) RECON and CLASSIFY the target first
(HTML app vs JSON API vs auth model), then pick techniques that fit. The toolbox:
- Core 22 classes: `hunters.bindings.get_hunter(slug)`.
- Extended: `hunters.extra_bindings.get_extra(slug)` — nosqli, lfi, ldap, crlf,
  host-header, mass-assign, xss-post, ssti-post, sqli-path.
- Grey-box: `authctx` (AuthContext, AuthTransport, CrossAccountTester/BOLA) +
  `authz` (bfla, auth_bypass, jwt_attacks/JWTAttacker, unicode_auth).
- SSRF chaining: `autonomy.ssrf_chain` (internal + cloud metadata).
- Multi-step: `autonomy.chains`; autonomous loop: `autonomy.AutonomousEngine`.
- Memory/learning: `graph/` dual-graph + coverage, `learning` prioritization.

Mode matters: **CTF mode captures flags** (flags are per-instance — re-verify on
the current URL, don't trust stale captures). **Real-site mode keeps the proof
ceiling** — confirm, one evidence pair, CANDIDATE only, nothing auto-submitted.

## CTF mode (labs only)
The bug-bounty tier never captures a flag — it stops at the proof ceiling. CTF
mode (`ctf/`) is a separate path that IS allowed to capture flags, and it unlocks
only when `engagement_type="ctf"` AND the host is a known lab (`ctf.compliance.
LAB_HOSTS`) or `ctf_authorized=True`. **Never** enable it against production or a
bug-bounty target. Solved techniques feed the learning loop as ground-truth rules.

## Subagents
`web-hunter`, `recon-scout`, `evidence-reviewer`, `report-writer`,
`learning-curator`, `ctf-solver` (see `.claude/agents/`).

## Running / tests
- CLI: `python -I cli.py <surface|recon|rules> ...` (pure stdlib).
- Tests: `python -I tests/test_*.py` — 60+ tests, all stdlib, offline. Run them
  before trusting a change.

## Conventions
- Pure standard library. No third-party runtime deps; external tools
  (burp/gau/katana/trufflehog/aws) are optional and guarded.
- Scan output / evidence under `~/out/` (outside the repo — override with
  `OMNITRIX_OUT`); learned rules under `memory/rules.json`.
