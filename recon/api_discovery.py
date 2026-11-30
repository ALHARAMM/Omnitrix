"""API discovery — find hidden API versions, roots and shadow endpoints.

The Neptune-API lesson: the real surface was `/api/v2` with a different auth
header (`X-Session` vs `X-Token`) that keyword recon missed. This module probes
version prefixes, common API roots, a resource wordlist, and — crucially —
derives sibling versions of any live endpoint (v1 -> v2/v3) and detects the auth
header each version expects. Bounded, low-traffic.

Takes a transport (engines.evidence Transport) so it runs through Burp / the UA
wrapper like everything else.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from engines.evidence import HTTPRequest

_ROOTS = ("/api/", "/api/v1/", "/api/v2/", "/api/v3/", "/api/latest/",
          "/v1/", "/v2/", "/v3/", "/rest/", "/api/rest/", "/graphql", "/api/graphql")
_RESOURCES = ("user", "users", "account", "accounts", "config", "status", "health",
              "admin", "secrets", "me", "session", "token", "orders", "products",
              "cart", "search", "profile", "settings", "internal", "debug", "keys")
_AUTH_RE = re.compile(r"(?i)(X-[A-Za-z-]*Token|X-[A-Za-z-]*Session|X-API-Key|"
                      r"Authorization|Bearer|X-Auth-Token)")
_VER_RE = re.compile(r"/v(\d+)\b")


@dataclass
class ApiMap:
    origin: str
    roots: list = field(default_factory=list)        # live API roots
    endpoints: list = field(default_factory=list)    # {url, status, auth_hint}
    versions: list = field(default_factory=list)     # ['v1','v2']
    auth_headers: list = field(default_factory=list)  # ['X-Token','X-Session']

    def to_dict(self) -> dict:
        return {"origin": self.origin, "roots": self.roots, "versions": self.versions,
                "auth_headers": self.auth_headers, "endpoints": self.endpoints}


def _origin(url: str) -> str:
    p = urlparse(url if "://" in url else "https://" + url)
    return f"{p.scheme}://{p.netloc}"


def discover(transport, base_url: str, max_requests: int = 140) -> ApiMap:
    origin = _origin(base_url)
    amap = ApiMap(origin=origin)
    seen_auth: set[str] = set()
    seen_ver: set[str] = set()
    n = 0

    def _get(path: str):
        nonlocal n
        if n >= max_requests:
            return None
        n += 1
        try:
            return transport.send(HTTPRequest("GET", origin + path, {}))
        except Exception:
            return None

    def _note(resp, url):
        if resp is None or resp.status_code == 404:
            return False
        amap.endpoints.append({"url": url, "status": resp.status_code,
                               "auth_hint": _auth_hint(resp)})
        m = _AUTH_RE.search(resp.body or "")
        if m:
            seen_auth.add(m.group(1))
        for v in _VER_RE.findall(url):
            seen_ver.add("v" + v)
        return True

    def _auth_hint(resp):
        m = _AUTH_RE.search(resp.body or "")
        return m.group(1) if m else ""

    # 1) live API roots
    live_roots = []
    for root in _ROOTS:
        resp = _get(root)
        if _note(resp, origin + root):
            live_roots.append(root)
    amap.roots = live_roots

    # 2) resources under each live root
    for root in live_roots:
        for res in _RESOURCES:
            resp = _get(root + res)
            _note(resp, origin + root + res)

    # 3) version drift: for any live /vN/<res>, probe sibling versions
    drift = []
    for ep in list(amap.endpoints):
        m = _VER_RE.search(ep["url"])
        if not m:
            continue
        cur = int(m.group(1))
        for other in range(1, 5):
            if other == cur:
                continue
            sib = _VER_RE.sub(f"/v{other}", ep["url"], count=1)
            drift.append(sib)
    for url in dict.fromkeys(drift):
        path = url[len(origin):]
        _note(_get(path), url)

    amap.auth_headers = sorted(seen_auth)
    amap.versions = sorted(seen_ver)
    # dedupe endpoints
    uniq = {}
    for e in amap.endpoints:
        uniq[e["url"]] = e
    amap.endpoints = list(uniq.values())
    return amap
