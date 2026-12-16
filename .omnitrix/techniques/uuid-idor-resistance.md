---
title: UUIDv4 IDOR resistance assessment
slug: uuid-idor-resistance
tags: [idor, uuid, access-control, enumeration, bola]
date_learned: 2026-12-16
triggers:
  - uuid idor
  - idor uuid
  - uuidv4 enumeration
  - unguessable id
  - bola uuid
---

## What
Applications using UUIDv4 (122 bits of randomness) for all object identifiers
are inherently resistant to IDOR enumeration. Assessment methodology to confirm
UUID usage and determine whether IDOR testing is worthwhile.

## Mechanism (why it works)
UUIDv4 format: `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx` where `x` is random hex
and `y` is `8`, `9`, `a`, or `b`. With 2^122 possible values, brute-forcing a
valid UUID is computationally infeasible. Unlike sequential integer IDs (1, 2,
3...), there's no way to guess the next valid identifier.

## When to use
- Assessing whether IDOR/BOLA testing is worthwhile on a target
- Target uses non-numeric identifiers in URLs or API responses
- Planning grey-box testing scope (skip enumeration, focus on cross-account access)

## Steps / Commands / Code
```bash
# Step 1: Identify the ID format from responses
# Look at URLs, API responses, Inertia.js JSON props:
GET /r/vw-spot (slug-based)
# Inertia JSON reveals: "id": "a1b2c3d4-e5f6-4789-abcd-ef0123456789"

# Step 2: Confirm UUIDv4 format
# Version 4 indicator: the 13th character is always '4'
# Variant indicator: the 17th character is 8, 9, a, or b
echo "a1b2c3d4-e5f6-4789-abcd-ef0123456789" | \
  grep -P '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'

# Step 3: Test fabricated UUIDs
GET /r/00000000-0000-4000-8000-000000000000  # Fabricated → expect 404
GET /r/ffffffff-ffff-4fff-bfff-ffffffffffff  # Fabricated → expect 404
# Both 404 = app correctly rejects non-existent UUIDs

# Step 4: Test slug guessing (if app uses slugs alongside UUIDs)
GET /r/cafe        # Common name → 404 = not predictable
GET /r/restaurant  # Generic → 404
GET /r/test        # Default → 404
# Slugs may be human-readable but are still set by admins, not sequential

# Step 5: Cross-account access test (requires two accounts)
# Account A creates object → get UUID from response
# Account B tries to access that UUID
# If 403/404 → proper access control
# If 200 with data → IDOR despite UUID (broken access control)
```

### Decision matrix
```
ID Format          Enumerable?  IDOR Risk    Action
Sequential int     YES          HIGH         Full IDOR testing
Short numeric      YES          HIGH         Full IDOR testing
UUIDv4             NO           LOW*         Skip enumeration, test cross-account only
UUIDv1             PARTIAL      MEDIUM       Time-based prediction possible
Hashid/encoded     MAYBE        MEDIUM       Test for decode, then assess
Slug (human name)  LIMITED      LOW-MEDIUM   Dictionary-based guessing
```
*LOW assumes proper access controls exist. UUID prevents enumeration but NOT
unauthorized access if the UUID is leaked (logs, URLs, referrer headers).

## Gotchas & detection/OPSEC notes
- **UUIDs prevent enumeration, not authorization bypass.** If a user obtains
  another user's UUID (from shared links, logs, referrer headers, API responses),
  the app MUST still enforce access control. Test cross-account access whenever
  you have two valid sessions.
- **UUIDv1 is NOT random** — it contains a timestamp and MAC address. UUIDv1
  can be predicted if you know when the object was created. Always verify the
  version (13th character: `1` = time-based, `4` = random).
- **Slug + UUID hybrid**: some apps use human-readable slugs in URLs but UUIDs
  internally. The slug might be guessable even if the UUID isn't. Test both.
- **Bulk endpoints**: even with UUIDs, an endpoint like `GET /api/resources`
  that returns ALL objects regardless of ownership is still an IDOR (mass
  assignment / excessive data exposure).
- **Information in Inertia JSON**: Inertia props may expose UUIDs of related
  objects (other restaurants, branches, users) that enable cross-object access
  testing without enumeration.

## Related
- [[inertia-json-recon]]
- [[eloquent-orm-defense-assessment]]
