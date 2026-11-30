# Burp-MCP runtime flow

Python can't call MCP tools. **Claude (the orchestrator) calls the Burp MCP
tool and hands the raw strings to `adapters/burp.py`.** The adapter is a pure,
offline-testable bridge; it never opens a socket itself.

## Autonomous hunter, but routed through Burp

```python
hunter = get_hunter("xss")(engagement, engine)
spec = hunter.send_spec(target)          # {content, targetHostname, targetPort, usesHttps}
```
Claude then calls the MCP tool with that spec:
`mcp__burp__send_http1_request(**spec)` (or `send_http2_request`), takes the raw
response it returns, and finishes:
```python
finding = hunter.from_burp_pair(spec["content"], raw_response, target)
```
Evidence is sealed (SHA-256 + sidecar) and credential-redacted on persistence,
`source="burp-mcp"`.

## Multi-step hunters (ssrf, smuggling, race, rce)

`hunt()` refuses these. Instead:
```python
for step in get_hunter("ssrf")(engagement, engine).plan(target):
    print(step)                          # operator/Claude drives the Burp steps
```
Confirm to the proof ceiling (OOB callback / timing), then:
```python
interactions = <mcp__burp__get_collaborator_interactions result>
if burp.oob_confirmed(interactions, my_token):
    finding = hunter.from_burp_pair(proving_request, proving_response, target,
                                    signal={"hit": True, "title": "...", "detail": "..."})
```

## Feeding Burp proxy history into the surface

```python
history = <mcp__burp__get_proxy_http_history result>
sb.add_burp_history(history)             # -> endpoints -> classified injection points
plan = sb.hunt_plan()
```

## Boundary

- The adapter **sends** un-redacted (Burp needs real creds); it **persists**
  redacted. Those are two different code paths and must stay that way.
- Scope + compliance gate are re-checked inside `from_burp_pair` — a
  Burp-captured pair for an out-of-scope host is still refused.
