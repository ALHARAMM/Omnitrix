"""Reflection-based hunters: XSS, Open Redirect, SSTI.

All probes are benign detection markers — they never execute a payload, follow
a redirect, or read anything sensitive (proof ceilings in core.compliance).
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xPoC"


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query))
    q[name] = value
    return urlunparse(parts._replace(query=urlencode(q)))


class XSSHunter(Hunter):
    """Reflected XSS: inject a unique HTML-breaking marker, detect it reflected
    UN-encoded in an HTML response. Confirmation of execution is the Burp+browser
    path; this emits a high-signal candidate."""
    slug = "xss"
    cwe = "CWE-79"
    default_severity = Severity.MEDIUM
    PAYLOAD = f'"{MARKER}<{MARKER}>'

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", _with_param(target, "q", self.PAYLOAD),
                           {"User-Agent": "omnitrix-xss/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        ctype = {k.lower(): v for k, v in response.headers.items()}.get("content-type", "")
        raw = f"<{MARKER}>"
        if raw in response.body and "html" in ctype.lower():
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": f"Reflected XSS candidate: marker reflected un-encoded",
                    "detail": f"Marker '{raw}' reflected without HTML-encoding in an "
                              f"HTML response. Confirm execution with "
                              f"alert(document.domain) in your own session."}
        return {"hit": False}


class OpenRedirectHunter(Hunter):
    slug = "redirect"
    cwe = "CWE-601"
    default_severity = Severity.LOW
    CONTROLLED = "https://omnitrix-poc.example/benign"

    def build_probe(self, target: str) -> HTTPRequest:
        # try the most common redirect params
        url = _with_param(target, "next", self.CONTROLLED)
        url = _with_param(url, "url", self.CONTROLLED)
        return HTTPRequest("GET", url, {"User-Agent": "omnitrix-redirect/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        h = {k.lower(): v for k, v in response.headers.items()}
        loc = h.get("location", "")
        if 300 <= response.status_code < 400 and self.CONTROLLED in loc:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "Open redirect: controlled destination reflected in Location",
                    "detail": f"Response {response.status_code} with Location → "
                              f"'{loc}'. Parameter-based open redirect."}
        return {"hit": False}


class SSTIHunter(Hunter):
    """Arithmetic-marker SSTI: inject {{7*OMNITRIX}} style and look for the product.
    Proof ceiling: arithmetic eval only, never file reads."""
    slug = "ssti"
    cwe = "CWE-1336"
    default_severity = Severity.HIGH
    # 7331 * 7 = 51317 — unlikely to occur by chance in a page.
    PAYLOADS = ("{{7331*7}}", "${7331*7}", "#{7331*7}", "<%= 7331*7 %>")
    EXPECT = "51317"

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", _with_param(target, "name", self.PAYLOADS[0]),
                           {"User-Agent": "omnitrix-ssti/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        if self.EXPECT in response.body and self.PAYLOADS[0] not in response.body:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "SSTI: template arithmetic was evaluated server-side",
                    "detail": f"Injected '{self.PAYLOADS[0]}' and the product "
                              f"'{self.EXPECT}' appeared in the response — the "
                              f"template engine evaluated the expression."}
        return {"hit": False}
