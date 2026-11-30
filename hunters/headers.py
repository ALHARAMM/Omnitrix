"""Header / policy hunters: Clickjacking, CSRF, Web Cache Poisoning.

New classes neither source tool covered as dedicated hunters.
"""
from __future__ import annotations

import re
from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xCP"


class ClickjackingHunter(Hunter):
    """Detect missing frame-protection on an HTML response (no X-Frame-Options
    and no CSP frame-ancestors). Proof: a framing PoC page, no real-user bait."""
    slug = "clickjacking"
    cwe = "CWE-1021"
    default_severity = Severity.LOW

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-cj/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        h = {k.lower(): v.lower() for k, v in response.headers.items()}
        ctype = h.get("content-type", "")
        if "html" not in ctype:
            return {"hit": False}
        xfo = h.get("x-frame-options", "")
        csp = h.get("content-security-policy", "")
        has_fa = "frame-ancestors" in csp
        if not xfo and not has_fa and response.status_code == 200:
            return {"hit": True, "severity": Severity.LOW,
                    "title": "Clickjacking: HTML page lacks frame protections",
                    "detail": "No X-Frame-Options and no CSP frame-ancestors on a "
                              "200 HTML page — framable. Build a framing PoC page; "
                              "require a sensitive state-changing action to rate it."}
        return {"hit": False}


class CSRFHunter(Hunter):
    """Flags session cookies set without SameSite protection — the precondition
    for cross-site request forgery. Full confirmation = reproduce a state change
    from a controlled test account."""
    slug = "csrf"
    cwe = "CWE-352"
    default_severity = Severity.MEDIUM

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-csrf/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        set_cookies = [v for k, v in response.headers.items() if k.lower() == "set-cookie"]
        weak = []
        for c in set_cookies:
            cl = c.lower()
            looks_session = any(t in cl for t in ("session", "sid", "auth", "token"))
            if looks_session and "samesite" not in cl:
                weak.append(c.split("=", 1)[0])
            elif looks_session and "samesite=none" in cl and "secure" not in cl:
                weak.append(c.split("=", 1)[0])
        if weak:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "CSRF precondition: session cookie without SameSite",
                    "detail": f"Cookie(s) {weak} set without a protective SameSite "
                              f"attribute. Confirm by replaying a state-changing "
                              f"request cross-site from a controlled test account."}
        return {"hit": False}


class CachePoisoningHunter(Hunter):
    """Unkeyed-input cache poisoning: send an unkeyed header (X-Forwarded-Host)
    with a marker and detect it reflected into the response. Proof ceiling:
    self-targeted cache key only — never poison a shared cache."""
    slug = "cache-poisoning"
    cwe = "CWE-444"
    default_severity = Severity.MEDIUM
    EVIL_HOST = f"{MARKER}.omnitrix-poc.example"

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target,
                           {"X-Forwarded-Host": self.EVIL_HOST,
                            "User-Agent": "omnitrix-cache/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        reflected = self.EVIL_HOST in (response.body or "")
        in_headers = any(self.EVIL_HOST in v for v in response.headers.values())
        if reflected or in_headers:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "Cache poisoning: unkeyed X-Forwarded-Host reflected",
                    "detail": "An unkeyed request header was reflected into the "
                              "response "
                              + ("body. " if reflected else "headers. ")
                              + "If this is cacheable, confirm with a self-targeted "
                                "cache key only — never poison the shared cache."}
        return {"hit": False}
