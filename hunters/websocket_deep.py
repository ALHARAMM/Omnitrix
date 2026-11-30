"""WebSocket deep testing (Phase 7) — beyond endpoint discovery.

Analyzes the WS handshake for Cross-Site WebSocket Hijacking (CSWSH) and builds
message-fuzzing / mutation payloads. Pure logic + builders (stdlib); the actual
WS connection is a guarded seam (needs a WS client + a target).

CSWSH: if the server completes the upgrade for a FOREIGN Origin while the session
is carried by cookies, a cross-site page can open an authenticated socket.
"""
from __future__ import annotations

import json

EVIL_ORIGIN = "https://omnitrix-poc.example"


def handshake_headers(ws_url: str, origin: str = EVIL_ORIGIN,
                      cookie: str | None = None) -> dict:
    """Headers for a cross-origin handshake probe."""
    h = {"Upgrade": "websocket", "Connection": "Upgrade",
         "Sec-WebSocket-Version": "13",
         "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
         "Origin": origin}
    if cookie:
        h["Cookie"] = cookie
    return h


def detect_cswsh(status_code: int, auth_via_cookie: bool, origin_echoed: bool = False) -> dict:
    """101 for a foreign Origin while auth rides on cookies => CSWSH."""
    upgraded = status_code == 101
    vuln = upgraded and auth_via_cookie
    return {"cswsh": vuln, "upgraded": upgraded,
            "detail": ("foreign-origin handshake upgraded with cookie auth → CSWSH"
                       if vuln else "handshake not exploitable cross-site")}


def message_mutations(message: str) -> list[str]:
    """Mutate a (JSON or text) WS message for injection / type-confusion / authz."""
    out = []
    try:
        obj = json.loads(message)
        if isinstance(obj, dict):
            for k in obj:
                # injection in each field
                for payload in ("' OR '1'='1", "<svg onload=alert(1)>", "../../etc/passwd"):
                    m = dict(obj); m[k] = payload
                    out.append(json.dumps(m))
                # type confusion
                m = dict(obj); m[k] = {"$ne": None}
                out.append(json.dumps(m))
                # privilege/role tamper
            for priv in ("role", "is_admin", "admin"):
                m = dict(obj); m[priv] = True
                out.append(json.dumps(m))
    except Exception:
        for payload in ("' OR '1'='1", "<svg onload=alert(1)>"):
            out.append(message + payload)
    # dedupe
    return list(dict.fromkeys(out))
