---
title: Cloudflare edge requires HTTP/2 — HTTP/1.1 returns 400
slug: http2-cloudflare-requirement
tags: [cloudflare, http2, burp, transport]
date_learned: 2026-12-16
triggers:
  - cloudflare 400
  - http/1.1 rejected
  - bad request cloudflare
  - burp http2
---

## What
Some Cloudflare-fronted sites reject raw HTTP/1.1 connections with 400 Bad
Request. All testing must use HTTP/2 (`mcp__burp__send_http2_request` in Burp
MCP, or `--http2` in curl).

## Mechanism (why it works)
Cloudflare's edge can be configured to require HTTP/2 or higher. When a client
connects with HTTP/1.1 plaintext framing over TLS, the edge returns
`400 Bad Request` with an HTML error page. This is separate from the WAF — it's
a transport-level rejection.

## When to use
- First request to a Cloudflare target returns 400 with generic error page
- `Server: cloudflare` in the 400 response
- Need to switch all Burp MCP calls from `send_http1_request` to `send_http2_request`

## Steps / Commands / Code
```python
# Burp MCP — always use http2 for Cloudflare targets:
mcp__burp__send_http2_request(
    pseudoHeaders={
        ":method": "GET",
        ":path": "/",
        ":authority": "target.example.com",
        ":scheme": "https"
    },
    headers={"User-Agent": "Mozilla/5.0 ...", "Accept": "text/html"},
    requestBody="",
    targetHostname="target.example.com",
    targetPort=443,
    usesHttps=True
)

# curl equivalent:
curl --http2 -v https://target.example.com/
```

## Gotchas & detection/OPSEC notes
- HTTP/2 uses pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`)
  instead of the HTTP/1.1 request line and Host header.
- Burp Suite's HTTP/2 support may require enabling in Project Settings.
- Some tools (sqlmap, ffuf, nikto) default to HTTP/1.1 — check for HTTP/2
  support flags or use a proxy that upgrades.

## Related
- [[cf-waf-sqli-path-bypass]]
