---
title: Laravel wildcard CORS on API prefix leaks future attack surface
slug: cors-wildcard-api-prefix
tags: [cors, laravel, api, misconfiguration, recon]
date_learned: 2026-12-16
triggers:
  - Access-Control-Allow-Origin *
  - cors wildcard
  - api prefix cors
  - laravel cors
---

## What
Laravel's default CORS configuration often sets `Access-Control-Allow-Origin: *`
on all routes under the `/api/` prefix, including 404 responses. This means
even when no API routes currently exist, the CORS header is served — and if API
endpoints are added later without fixing the CORS config, any origin can call them.

## Mechanism (why it works)
Laravel's `config/cors.php` defaults `paths` to `['api/*']` and
`allowed_origins` to `['*']`. The CORS middleware runs on matching path prefixes
regardless of whether a route exists for the specific URL, so 404 responses
under `/api/` still carry the permissive header.

## When to use
- Recon phase: check if `/api/anything` returns `Access-Control-Allow-Origin: *`
- Risk assessment: flag as informational now, potential medium if API routes appear
- Authenticated testing: if API routes exist, test cross-origin data exfiltration

## Steps / Commands / Code
```bash
# Check for wildcard CORS:
curl -sI https://target/api/nonexistent | grep -i access-control

# Expected output on misconfigured Laravel:
# Access-Control-Allow-Origin: *

# Verify it's prefix-wide (not route-specific):
curl -sI https://target/api/v1/anything
curl -sI https://target/api/v2/anything
# Same header on all = prefix-level CORS config
```

## Gotchas & detection/OPSEC notes
- Wildcard CORS (`*`) does NOT allow sending credentials (cookies) cross-origin
  per the spec. Browsers block `withCredentials: true` when the origin is `*`.
- However, if the app switches to reflecting the Origin header instead of `*`
  while still allowing credentials, it becomes exploitable.
- Document this as informational/low during unauthenticated testing; escalate
  if authenticated API endpoints are discovered.

## Related
- [[inertia-json-recon]]
