---
title: Laravel CSRF as secondary injection barrier
slug: laravel-csrf-injection-barrier
tags: [laravel, csrf, injection, barrier, defense-in-depth]
date_learned: 2026-12-16
triggers:
  - laravel csrf barrier
  - 419 page expired
  - csrf blocks injection
  - post injection csrf
  - laravel csrf sqli
---

## What
Laravel's CSRF middleware (`VerifyCsrfToken`) blocks all POST/PUT/PATCH/DELETE
requests without a valid token BEFORE the request reaches controllers or
database queries. This acts as a secondary barrier against injection via POST
body fields — even if WAF and ORM are bypassed, the payload never executes
without a valid session-bound CSRF token.

## Mechanism (why it works)
Laravel generates a per-session CSRF token stored in the encrypted session
cookie. Every state-changing request must include the token as `_token` in the
body or `X-XSRF-TOKEN` in the header. The middleware validates this BEFORE
routing to the controller. Invalid/missing token → 419 "Page Expired" response.
The request body (including any injection payloads) is never processed.

## When to use
- Testing POST/PUT/DELETE endpoints for injection (SQLi, SSTI, command injection)
- Assessing whether POST body injection is feasible without authentication
- Understanding why POST payloads consistently return 419

## Steps / Commands / Code
```bash
# Step 1: Confirm CSRF is active
POST /any-endpoint
Content-Type: application/json
{"test": "value"}
# Expected: 419 Page Expired → CSRF active

# Step 2: Attempt injection in POST body
POST /login
Content-Type: application/json
{"email":"test@test.com","password":"' OR 1=1-- -"}
# Expected: 419 → payload never reached the application logic

# Step 3: To actually test POST injection, you need a valid CSRF token:
# a. GET the page → extract XSRF-TOKEN cookie
# b. URL-decode and include as X-XSRF-TOKEN header
# c. Include the session cookie too
# d. NOW the POST body will be processed by the controller

# Step 4: Check for CSRF exceptions
# Laravel apps can exclude routes in VerifyCsrfToken::$except
# Common exceptions: webhook endpoints, API routes under /api/*
# API routes typically use token/key auth instead of CSRF
GET /api/endpoint  # May not require CSRF (uses auth middleware instead)
```

### CSRF bypass checklist
```
1. Check /api/* routes — often excluded from CSRF middleware
2. Check webhook endpoints — may accept unsigned POST
3. Check if GET is accepted for state-changing actions (misconfiguration)
4. Check for CSRF token in HTML forms: <input name="_token" value="...">
5. Check XSRF-TOKEN cookie (readable by JS, used for SPA AJAX requests)
```

## Gotchas & detection/OPSEC notes
- **CSRF protects against unauthenticated POST injection** — but authenticated
  users who have a valid session can still send arbitrary POST bodies through
  the CSRF check. Cross-account testing still matters.
- **API routes** (`/api/*`) typically use `api` middleware group which does NOT
  include CSRF verification. If the target has API endpoints, POST injection
  testing there bypasses CSRF.
- **SPA CSRF flow**: Inertia.js and other SPAs send the XSRF-TOKEN cookie
  value as the `X-XSRF-TOKEN` header. The cookie is NOT httponly (readable by
  JS) but IS encrypted — you can't forge it.
- **419 is definitive**: if you get 419, the request was rejected at the
  middleware layer. No controller code ran, no database query was made, no
  injection occurred.
- The CSRF token changes per session. Fresh cookies = fresh token.

## Related
- [[eloquent-orm-defense-assessment]]
- [[laravel-session-auth-recon]]
- [[cf-waf-sqli-path-bypass]]
