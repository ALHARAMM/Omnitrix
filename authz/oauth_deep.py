"""OAuth 2.0 / OIDC + session security deep analysis (Phase 6).

Pure analysis of authorize requests and session behavior (stdlib). Sending goes
through the normal transport/gate; these functions turn observed requests /
cookies into concrete, qualifying issues.
"""
from __future__ import annotations

from urllib.parse import urlparse, parse_qs

CONTROLLED = "https://omnitrix-poc.example/cb"


def analyze_authorize(url: str) -> dict:
    """Inspect an OAuth authorize URL for state / PKCE / response_type / redirect."""
    q = parse_qs(urlparse(url).query)

    def one(k):
        return (q.get(k) or [""])[0]

    issues = []
    has_state = bool(one("state"))
    has_pkce = bool(one("code_challenge"))
    response_type = one("response_type")
    if not has_state:
        issues.append({"kind": "missing-state", "severity": "medium",
                       "detail": "no `state` → login CSRF / code-injection risk"})
    if not has_pkce:
        issues.append({"kind": "no-pkce", "severity": "medium",
                       "detail": "no PKCE `code_challenge` → auth-code interception risk"})
    if response_type == "token" or "token" in response_type:
        issues.append({"kind": "implicit-flow", "severity": "medium",
                       "detail": "implicit flow (token in URL) — token leakage risk"})
    return {"has_state": has_state, "has_pkce": has_pkce,
            "response_type": response_type, "redirect_uri": one("redirect_uri"),
            "client_id": one("client_id"), "issues": issues}


def redirect_uri_swappable(authorize_url: str, controlled: str = CONTROLLED) -> str:
    """Return an authorize URL with redirect_uri replaced — if accepted, open
    redirect / token theft. (Caller sends it and checks the Location.)"""
    from urllib.parse import urlencode, urlunparse
    parts = urlparse(authorize_url)
    q = parse_qs(parts.query)
    q["redirect_uri"] = [controlled]
    return urlunparse(parts._replace(query=urlencode(q, doseq=True)))


# -- session security --------------------------------------------------------

def _session_id(cookies: dict) -> str | None:
    for k, v in (cookies or {}).items():
        if any(t in k.lower() for t in ("session", "sid", "auth", "jsession", "connect.sid")):
            return v
    return None


def session_fixation(cookies_pre_login: dict, cookies_post_login: dict) -> dict:
    """If the session id does NOT change across authentication, the pre-auth
    (attacker-set) session persists → fixation."""
    pre = _session_id(cookies_pre_login)
    post = _session_id(cookies_post_login)
    fixated = bool(pre and post and pre == post)
    return {"fixation": fixated, "rotated": bool(pre and post and pre != post),
            "detail": ("session id unchanged across login → session fixation"
                       if fixated else "session rotated on login (ok)")}


def privilege_change_without_rotation(cookies_before: dict, cookies_after_privesc: dict) -> dict:
    """A privilege change (e.g. become admin) that reuses the same session id is
    a session-security weakness."""
    a = _session_id(cookies_before)
    b = _session_id(cookies_after_privesc)
    weak = bool(a and b and a == b)
    return {"weak": weak,
            "detail": ("session not renewed after a privilege change"
                       if weak else "session renewed on privilege change (ok)")}
