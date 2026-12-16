---
title: Cloudflare WAF SQL keyword bypass via URL path segments
slug: cf-waf-sqli-path-bypass
tags: [cloudflare, waf-bypass, sqli, url-path]
date_learned: 2026-12-16
triggers:
  - cloudflare waf
  - sql injection path
  - waf bypass url path
  - sqli path segment
---

## What
Cloudflare WAF filters SQL keywords (`AND`, `OR`, `UNION`, `SELECT`, `SLEEP`,
`WAITFOR`) in **query string parameters** but does NOT filter them in **URL path
segments** or **JSON POST request bodies**.

## Mechanism (why it works)
Cloudflare's managed WAF ruleset applies SQL injection detection rules primarily
to query string key-value pairs. URL-encoded SQL payloads placed directly in the
URL path (`/r/vw-spot%27%20OR%201%3D1--%20-`) are decoded by the web server but
not inspected by the WAF's SQLi rules. Similarly, JSON POST bodies with SQL
keywords pass through unblocked.

## When to use
- Target is behind Cloudflare (check `Server: cloudflare` header, `cf-ray`)
- Standard query-param SQLi payloads are getting 403 Forbidden
- The app has path-based routing that feeds URL segments into database queries
- POST endpoints accept JSON bodies (API endpoints)

## Steps / Commands / Code
```
# Query param — WAF blocks (403):
GET /page?id=1' OR 1=1-- -

# URL path — WAF allows (reaches app):
GET /page/1%27%20OR%201%3D1--%20-

# JSON body — WAF allows (reaches app):
POST /api/endpoint
Content-Type: application/json
{"id": "1' OR 1=1-- -"}
```

Compare response codes: 403 = WAF block, 404/200/500 = reached the app.

## Gotchas & detection/OPSEC notes
- If the backend uses an ORM with parameterized queries (e.g., Eloquent, Django ORM,
  SQLAlchemy), reaching the app still won't achieve injection — the payload is treated
  as a literal string value.
- CSRF protection on POST endpoints may block requests before SQL execution.
- This bypass works as of Dec 2026 on Cloudflare's default managed ruleset. Custom
  WAF rules or higher security levels may catch path-based payloads.
- Always test both paths: WAF bypass is step 1, actual injection is step 2.

## Related
- [[cf-waf-xss-behavior]] (XSS filtering patterns on the same WAF)
- [[eloquent-parameterized-queries]]
