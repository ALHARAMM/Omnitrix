"""Burp Suite MCP binding.

Python cannot call MCP tools itself — Claude (the orchestrator) invokes the
Burp MCP tool (``send_http1_request`` / ``send_http2_request`` /
``get_proxy_http_history`` / ``get_collaborator_interactions``) at runtime and
hands the raw strings to this adapter. So this module is a pure, offline-testable
bridge:

  * ``build_send_spec``   — turn an HTTPRequest into the arg dict the Burp MCP
                            send tools expect (UN-redacted; we send real creds).
  * ``parse_raw_request`` /
    ``parse_raw_response`` — wire-format text -> HTTPRequest / HTTPResponse.
  * ``capture_via_burp``  — parse a captured pair and persist it through the
                            evidence engine (SHA-256 + redaction, source=burp-mcp).
  * ``ingest_proxy_history`` — Burp proxy history -> surface Endpoints.
  * ``oob_confirmed``     — check Collaborator interactions for an OOB token.

Runtime flow (driven by Claude):
    spec = build_send_spec(req)                  # -> pass to mcp__burp__send_http1_request
    raw_resp = <result of that MCP call>
    finding = hunter.from_burp_pair(spec["content"], raw_resp, target, signal)
"""
from __future__ import annotations

from urllib.parse import urlparse, urlunparse, parse_qsl

from engines.evidence import HTTPRequest, HTTPResponse
from surface.model import Endpoint


# --------------------------------------------------------------------------
# Request spec for the Burp MCP send tools
# --------------------------------------------------------------------------

def build_send_spec(request: HTTPRequest) -> dict:
    """Arg dict for mcp__burp__send_http1_request / send_http2_request.

    ``content`` is the UN-redacted wire request (Burp must send real headers);
    redaction only ever happens when evidence is *persisted*.
    """
    parts = urlparse(request.url)
    https = (parts.scheme or "https").lower() == "https"
    port = parts.port or (443 if https else 80)
    # Burp wants an origin-form target in the request line.
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = dict(request.headers)
    headers.setdefault("Host", parts.hostname or "")
    lines = [f"{request.method.upper()} {path} {request.http_version}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    content = "\r\n".join(lines) + "\r\n\r\n" + (request.body or "")
    return {
        "content": content,
        "targetHostname": parts.hostname or "",
        "targetPort": port,
        "usesHttps": https,
    }


# --------------------------------------------------------------------------
# Wire-format parsing
# --------------------------------------------------------------------------

def _split_head_body(raw: str) -> tuple[list[str], str]:
    raw = raw.replace("\r\n", "\n")
    if "\n\n" in raw:
        head, body = raw.split("\n\n", 1)
    else:
        head, body = raw, ""
    return head.split("\n"), body


def _parse_headers(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for ln in lines:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def parse_raw_request(raw: str, default_scheme: str = "https") -> HTTPRequest:
    lines, body = _split_head_body(raw)
    if not lines or not lines[0].strip():
        raise ValueError("empty request")
    parts = lines[0].split()
    method = parts[0]
    target = parts[1] if len(parts) > 1 else "/"
    version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    headers = _parse_headers(lines[1:])
    if target.lower().startswith("http://") or target.lower().startswith("https://"):
        url = target
    else:
        host = headers.get("Host") or headers.get("host") or ""
        url = f"{default_scheme}://{host}{target}" if host else target
    return HTTPRequest(method=method, url=url, headers=headers, body=body,
                       http_version=version)


def parse_raw_response(raw: str) -> HTTPResponse:
    lines, body = _split_head_body(raw)
    status_line = lines[0] if lines else "HTTP/1.1 0"
    bits = status_line.split(None, 2)
    version = bits[0] if bits else "HTTP/1.1"
    try:
        code = int(bits[1]) if len(bits) > 1 else 0
    except ValueError:
        code = 0
    reason = bits[2] if len(bits) > 2 else ""
    headers = _parse_headers(lines[1:])
    return HTTPResponse(status_code=code, headers=headers, body=body,
                        http_version=version, reason=reason)


# --------------------------------------------------------------------------
# Evidence capture from a Burp-captured pair
# --------------------------------------------------------------------------

def capture_via_burp(engine, raw_request: str, raw_response: str,
                     finding_id: str, engagement_id: str, state=None,
                     strategy_name: str = ""):
    """Persist a Burp-captured pair through the evidence engine."""
    req = parse_raw_request(raw_request)
    resp = parse_raw_response(raw_response)
    return engine.capture_from_pair(req, resp, finding_id, engagement_id,
                                    source="burp-mcp", strategy_name=strategy_name,
                                    state=state)


# --------------------------------------------------------------------------
# Proxy-history ingest -> surface endpoints
# --------------------------------------------------------------------------

def ingest_proxy_history(entries) -> list[Endpoint]:
    """Convert Burp proxy history into surface Endpoints.

    Accepts a list of dicts with either a raw ``request`` string, or explicit
    ``method`` / ``url`` fields (Burp MCP history shapes vary by version).
    """
    out: list[Endpoint] = []
    seen: set[str] = set()
    for e in entries or []:
        try:
            if isinstance(e, dict) and e.get("request"):
                req = parse_raw_request(e["request"])
                method, url = req.method, req.url
            elif isinstance(e, dict):
                method = (e.get("method") or "GET").upper()
                url = e.get("url") or ""
            else:
                url, method = str(e), "GET"
            if not url:
                continue
            parts = urlparse(url)
            params = tuple(k for k, _ in parse_qsl(parts.query))
            ct = ""
            if isinstance(e, dict):
                ct = (e.get("content_type") or "")
            ep = Endpoint(url=url, method=method, params=params,
                          content_type=ct, source="archive")
            if ep.key() in seen:
                continue
            seen.add(ep.key())
            out.append(ep)
        except Exception:
            continue
    return out


# --------------------------------------------------------------------------
# Collaborator (OOB) confirmation for multi-step hunters
# --------------------------------------------------------------------------

def oob_confirmed(interactions, token: str) -> bool:
    """True if any Collaborator interaction references our unique OOB token.

    ``interactions`` is whatever mcp__burp__get_collaborator_interactions
    returned (list of dicts / strings). We match the token as a substring of
    any serialized interaction — enough for SSRF / blind-RCE / XXE reachability
    proof (the proof ceiling; we never go further).
    """
    if not token:
        return False
    for it in interactions or []:
        blob = it if isinstance(it, str) else str(it)
        if token in blob:
            return True
    return False
