---
title: Inertia.js JSON props extraction for recon
slug: inertia-json-recon
tags: [inertia, laravel, recon, spa, json-props]
date_learned: 2026-12-16
triggers:
  - inertia.js
  - laravel spa
  - X-Inertia header
  - vue inertia
  - react inertia
---

## What
Inertia.js SPAs serve full page data as JSON props when you send the
`X-Inertia: true` header. This reveals the complete data model, internal UUIDs,
component names, shared props (auth state, flash messages, locale), and feature
flags — far more than the rendered HTML shows.

## Mechanism (why it works)
Inertia.js is a protocol between the server (Laravel/Rails adapter) and the
client (Vue/React/Svelte). When the server sees `X-Inertia: true` +
`X-Inertia-Version: <hash>`, it returns `Content-Type: application/json` with
the full page component name and all props, instead of a full HTML document.

## When to use
- Target returns HTML with `<div id="app" data-page="{...}">` (Inertia mount point)
- Response headers include `Vary: X-Inertia` or `X-Inertia: true`
- Asset paths contain `@inertiajs` or Inertia adapter references
- You want to extract internal IDs, feature flags, auth state, or data model structure

## Steps / Commands / Code
```bash
# Step 1: Get the Inertia version from initial HTML page
# Look for data-page attribute or the version in the JSON
curl -s https://target/page | grep -o 'version":"[^"]*' | head -1

# Step 2: Request JSON props
curl -s https://target/page \
  -H "Accept: application/json" \
  -H "X-Inertia: true" \
  -H "X-Inertia-Version: <version>|guest" \
  -H "X-Requested-With: XMLHttpRequest" | jq .

# Key fields to examine:
# .component    — Vue/React component name (reveals internal routing)
# .props        — all data passed to the page
# .props.auth   — authentication state (user object or null)
# .props.errors — validation error structure
# .sharedProps  — globally shared prop names
# .url          — reflects input (check for XSS in JSON context)
```

## Gotchas & detection/OPSEC notes
- The `X-Inertia-Version` must match the server's current asset version hash,
  otherwise you get a full HTML page redirect (409 Conflict).
- Append `|guest` to the version for unauthenticated requests.
- The `.url` prop URL-encodes special characters (`"` → `%22`, `<` → `%3C`),
  which prevents DOM-based XSS through Inertia's JSON rendering.
- Some apps expose different props to authenticated vs unauthenticated users —
  always compare both if you have credentials.
- Pagination params (`?page=`, `?per_page=`) may be ignored; the app might
  return all data in a single response regardless.

## Related
- [[laravel-session-auth-recon]]
