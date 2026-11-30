# Omnitrix — Usage Guide

Autonomous web/API penetration-testing tool that runs inside Claude Code.
**Authorized targets only** — your own systems, labs, or a bug-bounty program
within its published scope and rules of engagement.

---

## 1. Install / sync

```bash
cd ~ && unzip -o Omnitrix.zip          # or: git clone <your-repo> Omnitrix
cd ~/Omnitrix
for f in tests/test_*.py; do python3 -I "$f" | tail -1; done   # expect: all "N passed, 0 failed"
```

Requirements: **Python 3.8+ (standard library only — nothing to pip install).**
Optional: Burp Suite + Burp MCP, and tools like `gau`/`katana`/`trufflehog`
(all guarded — their absence is handled gracefully).

Open Claude Code **inside `~/Omnitrix`** — the green `OMNITRIX` status line
appears automatically (`.claude/settings.json` + `.claude/statusline.py`).

---

## 2. Quick start (slash command)

Inside Claude Code, in the Omnitrix directory:

```
/omni-pentest "*.target.com" https://target.com/ https://api.target.com/
```

- **First argument** = in-scope glob (e.g. `*.target.com`).
- **Rest** = seed URLs. Feed real endpoints/params — the engine tests what the
  surface knows, so good seeds = stronger results.

One flow, no modes:
- **URL only** → fully autonomous (recon → hidden-API discovery → classify → hunt).
- **URL + credentials** → it also runs the authenticated two-account passes.
- **Lab host** (hacker101/portswigger/htb/localhost) → captures flags.
- **Real target** → proof ceiling, findings stay `CANDIDATE`, nothing auto-submitted.

Other commands: `/omni-report`, `/omni-outcome <class> <disposition>`, `/omni-retro <id>`.

---

## 3. Python API

### Autonomous (just a URL)
```python
from schemas.engagement import Engagement
from autonomy.engine import AutonomousEngine, Budget
from learning.store import RuleStore

eng = Engagement(name="t", scope_in=["*.target.com"],
                 automated_tools_allowed=True, safe_harbor=True)
engine = AutonomousEngine(eng, learn_store=RuleStore("memory/rules.json").load(),
                          budget=Budget(max_rounds=8, max_intents=200))

# classify + discover hidden APIs + run core/extended/JSON hunters in ONE call
result, api_map, greybox = engine.autopwn("Assess target", ["https://target.com/"])
print(result.summary())        # findings, coverage %
print(result.coverage)         # tested vs untested ledger
```

### Grey-box (1–2 account sessions)
```python
from authctx.context import AuthContext
ctx = AuthContext()
ctx.add("A", {"Cookie": "session=AAA", "X-Token": "..."})
ctx.add("B", {"Cookie": "session=BBB", "X-Token": "..."})

engine = AutonomousEngine(eng, auth_context=ctx)
result, api_map, gb = engine.autopwn(
    "Assess", ["https://target.com/api/"],
    object_urls=["https://target.com/api/account/1"],     # objects owned by A
    owner_marker="a-string-only-A-should-see")            # proves BOLA
```
`owner_marker` is a value that appears only in account A's data (SSN, email,
name). A BOLA finding is raised when account B's response contains it.

### Bug-bounty program (mandatory User-Agent + low traffic)
```python
from adapters.ua_transport import UATransport
from engines.evidence import DirectHTTPTransport

# every request will carry the required marker
t = UATransport(" -BugBounty-grw-trading-fze-31337 ", DirectHTTPTransport())
engine = AutonomousEngine(eng, transport=t, budget=Budget(max_rounds=4, max_intents=40))
```
Keep the budget tight and go targeted when a program forbids high-traffic scanning.

### Attack chains (multi-step logic)
```python
from autonomy.chains import AttackChain, ChainStep
chain = AttackChain("auth", [
    ChainStep("login", method="POST", path="api/v1/user/login",
              headers={"Content-Type": "application/x-www-form-urlencoded"},
              body="username=alice&password=pw",
              extract={"token": r'"token":"([^"]+)"'}),
    ChainStep("read", method="GET", path="api/v1/user",
              headers={"X-Token": "{token}"},            # fact flows forward
              extract={"username": r'"username":"([^"]+)"'}),
])
res = engine.run_chain(chain, "https://target.com/")
```

---

## 4. What it tests (~35 classes)

- **Injection**: SQLi (query/path/JSON), NoSQLi (incl. JSON `$ne`), SSTI (incl. JSON),
  RCE, XXE, LDAP, LFI/path-traversal, CRLF, GraphQL.
- **XSS**: reflected/stored/DOM + POST-body.
- **Access control**: IDOR, two-account **BOLA**, **BFLA**, mass assignment (form+JSON),
  auth bypass.
- **Auth**: JWT attacks (alg:none, weak secret, alg confusion, kid, claim tamper),
  OAuth, unicode-normalization auth.
- **SSRF** + SSRF-chain (internal + cloud metadata).
- **Protocol**: request smuggling, cache poisoning, race, websocket, host-header.
- **Client-side**: CORS, CSRF, clickjacking, open redirect, prototype pollution.
- **Other**: deserialization, file upload.
- **Recon**: hidden API versions/shadow endpoints, secrets, buckets, takeover,
  exposed endpoints.

Classes that need active multi-request confirmation (ssrf/smuggling/race/rce) are
flagged for the Burp path, not auto-fired.

---

## 4b. Deep engines (advanced)

```python
# Unified deep analysis — feeds artifacts, gets CVSS-scored candidates
from autonomy.deep import DeepAnalyzer
d = DeepAnalyzer()
d.from_js(open("app.js").read(), "https://t/app.js")        # DOM-XSS source→sink
d.from_graphql("https://t/graphql", introspection_resp=body) # batching/alias/field-authz
d.from_oauth(authorize_url)                                  # state/PKCE/implicit
d.from_saml(saml_xml)                                        # unsigned / XSW
for c in d.candidates():
    print(c.severity, c.vuln_class, c.cvss.get("vector"))

# Blind SQLi (boolean + time)
from hunters.blind_sqli import BlindSQLiEngine
r = BlindSQLiEngine(eng, transport).test("https://t/item?id=1", "id")
print(r.confirmed, r.technique)                             # boolean | time

# Race condition (real concurrency)
from autonomy.race import RaceExecutor
from engines.evidence import HTTPRequest
rr = RaceExecutor(transport, concurrency=20).run(
    HTTPRequest("POST", "https://t/coupon", {}), expected_max=1)
print(rr.anomaly, rr.successes, rr.reproduced)

# CVSS for a finding / class
from reporting.cvss import base_score, suggest_for_class
print(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))  # 9.8 Critical
print(suggest_for_class("idor"))

# Throttle transport (bug-bounty low-traffic)
from adapters.throttle_transport import ThrottleTransport, RateConfig
t = ThrottleTransport(inner, RateConfig(rps=2, max_total=200, max_per_host=80))

# OOB (blind confirmation) — plug your Interactsh/Collaborator provider
from adapters.oob import OOBManager, InteractshProvider
oob = OOBManager(InteractshProvider(server="...", correlation_domain="..."))
tok = oob.new_token("ssrf"); url = oob.payload_url(tok)      # inject url; later:
oob.poll(); print(oob.confirmed(tok))

# Browser (optional: pip install playwright && playwright install chromium)
from adapters.browser import get_driver
drv = get_driver()
if drv.available():
    verdict = drv.verify_xss("https://t/page?q=<payload>", marker="omni123")
    print(verdict.executed)
```

## 5. Reading results

```python
for f in result.findings:
    print(f.severity.value, f.vuln_class, f.title, f.target)
    for ev in f.evidence:        # sealed HTTP request/response pair(s)
        print("  ", ev.artifact_path, ev.sha256[:16])

result.coverage     # {total_assets, tested_assets, completeness, ...}
engine.exploration  # dual-graph: intents / facts / findings + anchors
```
- Every finding is born **CANDIDATE** with **SHA-256-sealed, credential-redacted**
  evidence. Promotion to `VALIDATED` is a human + lifecycle step.
- POE-verify (quotes actually present in evidence): `core.poe.verify_finding(f)`.

---

## 6. Report

```python
from reporting.report import ReportBuilder
rb = ReportBuilder(result.findings, eng)
print(rb.readiness())                    # blockers if not ready
md = rb.technical_report()               # full report (blocked until evidence reviewed)
bb = rb.bug_bounty(finding_id)           # single H1/BC-style markdown
```
The final report is **blocked** until evidence is complete + reviewed; it includes
a SHA-256 integrity appendix that detects tampering.

---

## 7. Learning loop

```python
from learning import outcome, retro
store = RuleStore("memory/rules.json").load()
outcome.ingest_outcome(store, "idor", "validated", grounded=True); store.save()
proposals = retro.analyze(result.findings, engagement_id=eng.engagement_id)
```
Solved/validated techniques become high-confidence rules that reprioritize the
next hunt.

---

## 8. Safety model (do not remove)

- **Scope-first** — out-of-scope targets refused.
- **Compliance + approval gate** — mutating / multi-step actions are flagged for
  human approval, never auto-fired (fail-closed judge).
- **Proof ceiling** — confirm, capture one evidence pair, stop. No data
  exfiltration/modification, no DoS.
- **Human-in-the-loop** — findings stay CANDIDATE; nothing auto-submitted.
- **Lab vs real** — flag capture only on recognized lab hosts; real targets keep
  the proof ceiling.

---

## 9. Customization

- **Status line**: edit `.claude/statusline.py` (colors, text). Swap the glyph on
  the `DIAL` line if your font lacks it.
- **Lab hosts** (CTF mode): `ctf/compliance.py` → `LAB_HOSTS`.
- **Learned rules**: `memory/rules.json`.

---

## 10. Testing / development

```bash
for f in tests/test_*.py; do python3 -I "$f"; done      # all suites
python3 -I tests/test_integration.py                     # end-to-end proof
```
Pure stdlib, fully offline — safe to run anywhere.
