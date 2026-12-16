---
title: Eloquent ORM defense-in-depth SQLi assessment
slug: eloquent-orm-defense-assessment
tags: [eloquent, laravel, orm, sqli, parameterized, defense-in-depth]
date_learned: 2026-12-16
triggers:
  - eloquent sqli
  - laravel orm injection
  - parameterized queries laravel
  - orm defense
  - eloquent sql injection
---

## What
Methodology for assessing whether a Laravel/Eloquent application is vulnerable
to SQL injection despite the ORM's default parameterized queries. Identifies
the rare cases where Eloquent CAN be bypassed versus the common case where
it's safe.

## Mechanism (why it works)
Eloquent ORM uses PDO prepared statements by default. All `where()`, `find()`,
`findOrFail()`, and query builder methods bind user input as parameters, not
string concatenation. However, certain Eloquent methods accept raw SQL:
`whereRaw()`, `selectRaw()`, `DB::raw()`, `DB::statement()`, `orderByRaw()`.
If user input reaches these methods unsanitized, injection is possible despite
the ORM.

## When to use
- Testing a Laravel application for SQL injection
- WAF bypass succeeded (payload reached the app) but no injection behavior seen
- Need to determine if further SQLi testing is worthwhile or if the ORM makes
  it futile

## Steps / Commands / Code
```bash
# Step 1: Confirm Eloquent is in use
# Look for Laravel indicators (see [[laravel-session-auth-recon]])
# Check response behavior: SQL syntax errors → raw queries; clean 404 → ORM

# Step 2: Test three evidence layers

# Layer A — Query param injection (usually ignored by Eloquent):
GET /page?id=1'              # If 200 OK unchanged → param not in query
GET /page?id=1' AND '1'='1   # If same response → param ignored entirely

# Layer B — URL path slug injection (may reach findOrFail):
GET /page/test'              # If 404 "not found" → slug used as literal param
GET /page/test' OR 1=1-- -  # If still 404 → parameterized (safe)
                              # If 200 or different data → RAW QUERY (vulnerable!)

# Layer C — POST body injection:
POST /endpoint
{"field": "test' OR 1=1-- -"}  # Watch for behavior change vs baseline

# Step 3: Assess the three-layer defense model
# 1. Cloudflare WAF (blocks in query params, may allow in path/body)
# 2. CSRF protection (blocks unsigned POST requests)
# 3. Eloquent ORM (parameterizes all standard query methods)
# All three must fail for injection to succeed.
```

### Vulnerable vs safe Eloquent patterns
```php
// SAFE — parameterized (vast majority of Laravel code):
User::where('email', $request->email)->first();
Restaurant::findOrFail($slug);
Order::where('id', $id)->where('user_id', auth()->id())->first();

// VULNERABLE — raw SQL with user input:
DB::select("SELECT * FROM users WHERE email = '$email'");
User::whereRaw("name LIKE '%$search%'")->get();
Order::orderByRaw($request->sort)->get();
DB::statement("DROP TABLE $table");
```

### Decision tree
```
1. Payload in query param → app ignores it → NOT VULNERABLE (param not wired to DB)
2. Payload in URL path → 404 with quote as literal → NOT VULNERABLE (parameterized)
3. Payload in URL path → different behavior → POTENTIALLY VULNERABLE (investigate)
4. Payload in POST body → 419 CSRF → BLOCKED BEFORE DB (need valid CSRF to test)
5. Payload in POST body with CSRF → error/behavior change → POTENTIALLY VULNERABLE
```

## Gotchas & detection/OPSEC notes
- **Most Laravel apps are safe by default.** The ORM's parameterization covers
  95%+ of database interactions. Only `*Raw()` methods and `DB::` raw calls
  are vulnerable.
- **Query params being ignored doesn't mean the app is safe** — it means those
  params aren't connected to database queries. Test ALL input vectors.
- **Slug-based routing** (`/r/{slug}`) typically uses `findOrFail($slug)` which
  is parameterized. The slug is treated as a literal string value, not SQL.
- **Error-based detection**: Eloquent catches PDO exceptions and returns generic
  errors. You won't see SQL syntax errors unless `APP_DEBUG=true`.
- **Time-based blind**: Eloquent's parameterization prevents `SLEEP()` injection
  in standard methods. If a timing delay is observed, it's strong evidence of
  raw SQL usage.

## Related
- [[cf-waf-sqli-path-bypass]]
- [[cf-waf-behavior-map]]
- [[laravel-csrf-injection-barrier]]
