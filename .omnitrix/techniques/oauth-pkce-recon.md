---
title: OAuth PKCE flow recon from unauthenticated redirect
slug: oauth-pkce-recon
tags: [oauth, pkce, microsoft, entra, recon]
date_learned: 2026-12-16
triggers:
  - oauth redirect
  - microsoft login
  - entra id
  - PKCE
  - auth/microsoft
  - authorization code flow
---

## What
Hitting the OAuth initiation endpoint (e.g., `/auth/microsoft`) without
authentication triggers a 302 redirect to the identity provider. The redirect
URL leaks: tenant ID, client ID, redirect URI, scopes, PKCE method, and
rate-limit configuration.

## Mechanism (why it works)
OAuth 2.0 Authorization Code flow starts by redirecting the user to the IdP's
authorize endpoint. All parameters are in the URL and are not secret per the
OAuth spec, but they're useful for recon: the tenant ID narrows the organization,
the client ID can be used to query the IdP's app manifest, and the scopes reveal
what permissions the app requests.

## When to use
- Target has SSO/OAuth login (Microsoft, Google, Okta, Auth0, etc.)
- You want to identify the organization's IdP tenant
- You want to verify PKCE is enabled (mitigates code interception)
- You need the redirect_uri for open redirect testing

## Steps / Commands / Code
```bash
# Trigger the OAuth flow:
curl -sI https://target/auth/microsoft | grep Location

# Parse the redirect URL for:
# - client_id: the app's registered OAuth client
# - tenant ID: (in the URL path for Entra/Azure AD)
# - redirect_uri: must match registered URI (test for open redirect)
# - code_challenge + code_challenge_method: PKCE presence (S256 = good)
# - scope: what data the app can access
# - prompt: select_account / login / consent

# Check rate limiting on auth endpoints:
# X-Ratelimit-Limit: 20 (per-minute cap)
# X-Ratelimit-Remaining: 19
```

## Gotchas & detection/OPSEC notes
- PKCE (S256) means authorization code interception attacks are mitigated.
  Don't waste time on code replay if PKCE is present.
- The redirect_uri is hardcoded server-side in well-configured apps. If it
  reflects user input, test for open redirect / OAuth redirect manipulation.
- Rate limiting on the auth endpoint (e.g., 20/min) limits brute-force but
  note this is per the application, not per the IdP.
- Triggering many OAuth flows may generate logs on the IdP side.

## Related
- [[laravel-session-auth-recon]]
