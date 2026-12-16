---
title: Laravel encrypted session cookie fingerprinting
slug: laravel-session-auth-recon
tags: [laravel, session, cookies, recon, fingerprinting]
date_learned: 2026-12-16
triggers:
  - laravel cookies
  - multi_restaurant_pos_session
  - XSRF-TOKEN
  - laravel session
  - AES-256-CBC cookie
---

## What
Laravel uses AES-256-CBC encrypted session cookies with HMAC integrity. The
cookie name, structure, and companion cookies reveal the framework, auth model,
and security configuration without needing to authenticate.

## Mechanism (why it works)
Laravel's session cookie is a base64-encoded JSON blob containing `iv`, `value`,
`mac`, and `tag` fields. The cookie name is configurable (defaults to
`laravel_session` but apps rename it). Companion cookies like `XSRF-TOKEN`
(plaintext-readable, used by JavaScript for CSRF) and `HASH_*` cookies confirm
Laravel. The `device_id` cookie indicates device fingerprinting.

## When to use
- Identifying the backend framework during recon
- Determining if JWT or session auth is used (session = no JWT attack surface)
- Understanding the CSRF protection model before testing POST endpoints

## Steps / Commands / Code
```bash
# Fingerprint from Set-Cookie headers:
curl -sI https://target/ | grep -i set-cookie

# Laravel indicators:
# 1. Session cookie: base64 JSON with {iv, value, mac, tag}
# 2. XSRF-TOKEN cookie: same structure, secure + samesite=lax (NOT httponly)
# 3. HASH_* cookies: SHA-1 hashes of companion cookies
# 4. 419 "Page Expired" on CSRF failure (unique to Laravel)
# 5. "Illuminate" or "Laravel" in error pages (debug mode)

# Decode XSRF-TOKEN (URL-decoded, then base64-decoded):
echo '<cookie_value>' | python3 -c "
import sys, json, base64
from urllib.parse import unquote
val = unquote(sys.stdin.read().strip())
print(json.dumps(json.loads(base64.b64decode(val)), indent=2))
"
# Shows: iv (16 bytes b64), value (encrypted), mac (HMAC-SHA256), tag
```

## Gotchas & detection/OPSEC notes
- Laravel session cookies are encrypted and tamper-proof (HMAC). Don't waste time
  trying to decode or forge them without the APP_KEY.
- The XSRF-TOKEN cookie is NOT httponly (readable by JS) but IS encrypted —
  you can't just paste it as the X-XSRF-TOKEN header; Laravel decrypts and
  compares server-side.
- If you see `device_id` cookie with long expiry (~400 days), the app tracks
  devices persistently — potential for device fingerprint correlation.

## Related
- [[inertia-json-recon]]
- [[cf-waf-sqli-path-bypass]]
