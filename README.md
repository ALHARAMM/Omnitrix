<div align="center">

# ⬡ OMNITRIX

### Autonomous, evidence-first web & API penetration testing — inside Claude Code

[![Tests](https://img.shields.io/badge/tests-223%20passing-brightgreen)](#testing)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](#requirements)
[![Deps](https://img.shields.io/badge/runtime%20deps-0%20(stdlib)-success)](#requirements)
[![Classes](https://img.shields.io/badge/vuln%20classes-~35-orange)](#what-it-tests)
[![License](https://img.shields.io/badge/license-authorized%20use%20only-lightgrey)](#license)

*Give it a URL and it works. Give it credentials and it goes deeper.
One run: recon → hidden-API discovery → the full hunter swarm → grey-box → report —
every finding sealed with court-grade evidence.*

[Quick start](#quick-start) · [What it tests](#what-it-tests) · [Usage](USAGE.md) · [Safety](#safety-model)

</div>

---

> ⚠️ **Authorized testing only.** Omnitrix runs active security tests. Use it solely
> against systems you own, labs, or bug-bounty targets within their published scope
> and rules. A compliance gate runs before every active request; nothing is auto-submitted.

---

## What is Omnitrix?

A modular, autonomous web/API pentester that runs as slash commands and a subagent
inside Claude Code — or standalone from Python. **One agent, one flow:** it recons
and classifies the target, discovers hidden API versions, runs the core 22 hunters
plus extended + JSON-body injection in a single loop, adds the authenticated
two-account passes when you provide credentials, and writes every finding into a
dual-graph with SHA-256-sealed, credential-redacted evidence.

- **It adapts, it doesn't script.** Detects html vs JSON API, lab vs real target,
  and picks the techniques that fit.
- **Evidence, not scanner noise.** Every finding is born `CANDIDATE` with a sealed
  request/response pair; POE verification checks the proof actually backs the claim.
- **Autonomy with brakes.** Scope gate, fail-closed approval judge, per-class proof
  ceilings, budgets, and an untrusted-output boundary (prompt-injection defense).
- **Pure standard library.** Zero runtime dependencies, fully offline-testable;
  external tools (Burp, gau, trufflehog…) are optional and guarded.

---

## Quick start

```bash
git clone https://github.com/<you>/omnitrix.git && cd omnitrix
for f in tests/test_*.py; do python3 -I "$f" | tail -1; done   # all green
```

Inside Claude Code (in the Omnitrix dir):

```
/omni-pentest "*.target.com" https://target.com/ https://api.target.com/
```

Or from Python:

```python
from schemas.engagement import Engagement
from autonomy.engine import AutonomousEngine

eng = Engagement(name="t", scope_in=["*.target.com"],
                 automated_tools_allowed=True, safe_harbor=True)
result, api_map, greybox = AutonomousEngine(eng).autopwn(
    "Assess target", ["https://target.com/"])
print(result.summary())
```

Full guide: **[USAGE.md](USAGE.md)** — grey-box, bug-bounty (mandatory UA, low-and-slow),
attack chains, reporting, and the learning loop.

---

## What it tests

~35 web/API classes — serious **OWASP Web + API Top 10** coverage:

| Category | Classes |
|---|---|
| **Injection** | SQLi (query/path/**JSON**), NoSQLi (incl. **JSON `$ne`**), SSTI (incl. JSON), RCE, XXE, LDAP, LFI/path-traversal, CRLF, GraphQL |
| **XSS** | reflected / stored / DOM + POST-body |
| **Access control** | IDOR, two-account **BOLA**, **BFLA**, mass assignment (form+JSON), auth bypass |
| **Authentication** | JWT attacks (alg:none, weak-secret, alg-confusion, kid, claim-tamper), OAuth, unicode-normalization auth |
| **SSRF** | SSRF + SSRF-chain (internal services + cloud metadata) |
| **Protocol** | request smuggling, cache poisoning, race, websocket, host-header |
| **Client-side** | CORS, CSRF, clickjacking, open redirect, prototype pollution |
| **Other** | deserialization, file upload |
| **Deep engines** | blind SQLi (boolean/time) · race (real concurrency) · request smuggling (CL.TE/TE.CL/…) · DOM-XSS static analysis · OOB/Collaborator correlation · GraphQL (batching/alias/field-authz) · WebSocket (CSWSH/fuzz) · business-logic hypotheses · OAuth/OIDC · SAML (XSW) · MFA/session/reset |
| **Tooling** | payload engine (context-aware + mutations) · throttling transport (rps/jitter/429) · CVSS 3.1 scoring · scanner adapters (nuclei/dalfox/sqlmap) · Playwright seam (DOM-XSS verify, SPA crawl) |
| **Recon** | **hidden API versions / shadow endpoints**, OpenAPI ingestion, secrets, buckets, takeover, exposed endpoints |

---

## How it works

```
                       autopwn(url [, creds])
                                │
     ┌──────────┬───────────────┼───────────────┬───────────────┐
  classify   API discovery   surface build   integrated hunt   grey-box
  html/api   /api/v2, auth    endpoints/      core 22 +         two-account
             header drift     params/JSON     extended + JSON   BOLA/BFLA/JWT
                                │
                          dual-graph (assets + exploration + coverage)
                                │
                     CANDIDATE findings + sealed evidence
                                │
                 review · POE-verify · readiness-gated report
                                │
                   outcome → retro → learned rules (reprioritize next hunt)
```

- **Approval gate** (fail-closed) flags mutating / multi-step actions for human
  approval — they are never auto-fired.
- **Proof ceiling** per class: confirm, one evidence pair, stop.
- **Lab vs real:** flag capture only on recognized lab hosts; real targets keep the
  proof ceiling and emit `CANDIDATE` only.

---

## Project structure

```
schemas/     canonical models (Finding, Evidence, Engagement)
core/        scope · compliance · approval · lifecycle · review · poe · boundary
surface/     endpoint/param/form/JS/OpenAPI extraction → hunt plan
recon/       secrets · buckets · takeover · exposed · ownership · api-discovery
hunters/     the 22-class swarm + extended (JSON/path/nosqli/ldap/crlf/…)
authctx/     grey-box: two-account auth context + BOLA tester
authz/       JWT attacks · BFLA · auth bypass · unicode auth
autonomy/    the engine (autopwn loop) · attack chains · ssrf-chain
graph/       dual-graph (asset + exploration) + anchors + coverage
engines/     HTTP-first evidence engine (SHA-256 + redaction)
reporting/   readiness-gated report renderers
learning/    rules · outcomes · retro · prioritizer
adapters/    Burp-MCP bridge · mandatory-UA transport
ctf/         lab-only flag capture → learning loop
.claude/     1 pentest agent + commands + green status line
tests/       163 tests (pure stdlib, offline + end-to-end integration)
```

---

## Safety model

- **Scope-first** — out-of-scope targets refused; surface drops them at build time.
- **Compliance + fail-closed approval gate** — any uncertainty resolves to *ask*,
  never *allow*; mutating/multi-step actions are flagged, not auto-run.
- **Proof ceiling** — never exfiltrate/modify/delete data, never DoS.
- **Evidence** — sealed SHA-256, credentials redacted on persistence.
- **Human-in-the-loop** — findings stay CANDIDATE; nothing is auto-submitted.
- **Untrusted-output boundary** — target output is framed as data (prompt-injection defense).

---

## Testing

```bash
for f in tests/test_*.py; do python3 -I "$f"; done
python3 -I tests/test_integration.py     # proves one run exercises core + extended + grey-box
```
223 tests, pure standard library, fully offline. Browser (Playwright), OOB
server, and external scanners are optional, guarded integration seams.

---

## Requirements

- Python 3.8+ (standard library only).
- Optional: Burp Suite + Burp MCP; `gau`/`katana`/`subfinder`/`trufflehog`/`aws`/`gh`
  (guarded — absence handled gracefully).

---

## License

Provided as-is, for **educational and authorized security-testing purposes only**.
You are responsible for having explicit permission to test any target.

<div align="center"><sub>Confirm, don't exploit. Evidence over noise.</sub></div>
