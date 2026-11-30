# GRW / dropXL — targeted test plan (redteam-web methodology × Omnitrix execution)

Authorized YesWeHack engagement. **Active traffic runs only from your authorized
setup (Kali + Burp + VPN + YWH identity).** This plan is the brain; Omnitrix +
Burp are the hands. redteam-web supplies the per-endpoint methodology; Omnitrix
executes within the ROE.

## Setup (do once, in your authorized env)
1. Burp up with MCP + proxy listener; add the UA Match-and-Replace rule.
2. In Omnitrix, build the transport so the UA is enforced on every request:
   ```python
   from adapters.ua_transport import UATransport
   from engines.evidence import DirectHTTPTransport   # or your Burp-driven transport
   t = UATransport(" -BugBounty-grw-trading-fze-31337 ", DirectHTTPTransport())
   ```
3. Load scope from `engagements/grw-dropxl/scope.yaml`.
4. Self-register accounts A and B (YWH alias; you confirm email/OTP).

## Target profile: a B2B dropshipping platform
High-value, qualifying bug classes map to these features (test in this order):

| # | Feature (look for it first) | Primary classes | redteam-web module |
|---|---|---|---|
| 1 | **Product / image import by URL** (supplier import) | **SSRF / XSPA**, LFI | `ssrf.md`, `path-traversal.md` |
| 2 | **Multi-store / multi-seller objects** (orders, products, customers, invoices) | **IDOR / BOLA**, vertical priv-esc (BFLA) | `access-control.md`, `api-testing.md` |
| 3 | **Checkout / cart / coupons / pricing** | **Business logic** (price/qty/coupon tamper) | `business-logic.md` |
| 4 | **Account / profile / settings API** (`/api/...`) | IDOR, mass-assignment, auth-bypass | `access-control.md`, `authentication.md` |
| 5 | **Registration / login / password-reset / session token** | broken auth, auth-bypass, JWT/token flaws | `authentication.md`, `jwt.md`, `oauth.md` |
| 6 | **Catalog upload (CSV/XML), file upload** | XXE (XML), upload→RCE/LFI | `xxe.md`, `file-upload.md` |
| 7 | **Search / filters / any reflected or stored field** | SQLi, XSS (impactful) | `sqli.md`, `xss.md` |

## Execution per endpoint (targeted, low-and-slow)
1. **Dossier first (redteam-web):** for each endpoint — what it does (evidence),
   input/output, auth/object boundary, applicable topic+subtopic, safe test
   hypothesis, what counts as confirmed vs false-positive.
2. **Then execute with Omnitrix** (through the UA transport + Burp), tight budget:
   - `hunters.extra_bindings.get_extra("nosqli"/"lfi"/"sqli-path"/"mass-assign")` and
     `hunters.bindings.get_hunter(...)` on the SPECIFIC endpoint, not the whole surface.
   - Grey-box: `authctx.AuthContext` + `AuthTransport` for authed probes;
     `eng.run_greybox([object_urls], owner="A", other="B", owner_marker="<A-private>")`
     for BOLA; `authz.bfla.BFLATester` for admin/seller functions;
     `authz.auth_bypass`, `authz.jwt_attacks.JWTAttacker` on the session token.
   - SSRF: confirm the import feature fetches your controlled URL (OOB), then STOP at
     reachability proof (`autonomy.ssrf_chain` only inside proof ceiling).
3. **Confirm with evidence:** no finding without a real boundary failure + impact
   (not a status code / reflection / scanner alert). Capture one Burp request/response
   pair. POE-verify (`core.poe.verify_finding`).

## Highest-probability wins on a platform like this
- **BOLA across sellers** (account B reads/edits account A's orders/products) — API1.
- **SSRF via product/image import** — qualifying, high CVSS.
- **Business-logic price/coupon manipulation** — qualifying, real impact.
- **Mass-assignment / vertical priv-esc** (become a privileged seller/admin) — API5/A01.

## Do NOT waste effort on (non-qualifying)
clickjacking, missing headers, user-enum, rate-limit, GraphQL introspection,
blind SSRF w/o PoC, info-disclosure w/o PoC, CSV injection, SSL/TLS best-practice.

## Reporting (after KYC validates)
Per finding: class, affected URL, clear PoC steps + request/response evidence,
security impact, remediation. One finding at a time; no public disclosure.
