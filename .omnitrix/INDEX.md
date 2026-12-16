# Omnitrix Learning Index

## Techniques

- [CF WAF SQLi Path Bypass](techniques/cf-waf-sqli-path-bypass.md) — Cloudflare WAF skips SQL keyword filtering on URL path segments and JSON bodies; triggers: `cloudflare waf`, `sqli path`, `waf bypass`
- [Inertia.js JSON Recon](techniques/inertia-json-recon.md) — Extract full data model via `X-Inertia: true` header; triggers: `inertia`, `laravel spa`, `X-Inertia`
- [Laravel Session Auth Recon](techniques/laravel-session-auth-recon.md) — Fingerprint Laravel from encrypted session cookies and XSRF-TOKEN; triggers: `laravel cookies`, `XSRF-TOKEN`, `419 Page Expired`
- [CF Origin IP Discovery](techniques/cf-origin-ip-discovery.md) — Full methodology to find the real server IP behind Cloudflare (DNS, mail, certs, Shodan, outbound tricks); triggers: `cloudflare origin ip`, `real ip behind cloudflare`, `cf bypass origin`
- [CF WAF Bypass Payloads](techniques/cf-waf-bypass-payloads.md) — SQLi/XSS/SSTI payload catalog with encoding, comments, and obfuscation to evade CF WAF; triggers: `cloudflare waf bypass`, `cf 403 bypass`, `waf bypass payloads`
- [CF WAF Header Spoof](techniques/cf-waf-header-spoof.md) — X-Forwarded-For / True-Client-IP / CF-Connecting-IP spoofing to bypass IP-based WAF rules; triggers: `cloudflare header bypass`, `ip whitelist bypass`, `X-Forwarded-For bypass`
- [CF WAF Behavior Map](techniques/cf-waf-behavior-map.md) — Empirical map of what CF blocks vs allows by input location (query/path/body/headers); triggers: `cloudflare what gets blocked`, `cf waf rules`, `waf behavior`
- [HTTP/2 Cloudflare Requirement](techniques/http2-cloudflare-requirement.md) — Cloudflare edge rejects HTTP/1.1 with 400; triggers: `cloudflare 400`, `http/1.1 rejected`
- [CORS Wildcard on API Prefix](techniques/cors-wildcard-api-prefix.md) — Laravel default CORS serves `Access-Control-Allow-Origin: *` on all `/api/*` including 404s; triggers: `cors wildcard`, `api cors`
- [OAuth PKCE Recon](techniques/oauth-pkce-recon.md) — Unauthenticated OAuth redirect leaks tenant, client_id, scopes, PKCE status; triggers: `oauth redirect`, `entra id`, `PKCE`
- [Burp MCP Collaborator SSRF](techniques/burp-mcp-collaborator-ssrf.md) — Blind SSRF detection via Collaborator out-of-band callbacks through Burp MCP; triggers: `blind ssrf`, `collaborator ssrf`, `oast ssrf`
- [Eloquent ORM Defense Assessment](techniques/eloquent-orm-defense-assessment.md) — Assess SQLi feasibility against Eloquent's parameterized queries + identify raw SQL escape hatches; triggers: `eloquent sqli`, `orm defense`, `laravel orm injection`
- [Laravel CSRF Injection Barrier](techniques/laravel-csrf-injection-barrier.md) — CSRF middleware blocks POST injection payloads before they reach app logic (419); triggers: `laravel csrf barrier`, `419 page expired`, `csrf blocks injection`
- [CF Double-Encoding Passthrough](techniques/cf-double-encoding-passthrough.md) — `%2527` passes WAF as literal `%27`; exploitable only if backend double-decodes; triggers: `double encoding bypass`, `%2527 cloudflare`, `cf encoding bypass`
- [UUID IDOR Resistance](techniques/uuid-idor-resistance.md) — UUIDv4 prevents enumeration but not authorization bypass; skip brute-force, focus cross-account; triggers: `uuid idor`, `uuidv4 enumeration`, `bola uuid`

## Playbooks

- [Laravel + Inertia.js Unauth Pentest](playbooks/laravel-inertia-unauth-pentest.md) — Full unauthenticated testing workflow for Laravel/Inertia/Cloudflare stack; triggers: `laravel inertia pentest`

## Agents

(none yet)
