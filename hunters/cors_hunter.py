"""Reference hunter: CORS misconfiguration (a NEW class neither source had).

Demonstrates the full pattern: reflect an attacker Origin, read it back from
Access-Control-Allow-* response headers, and emit a CANDIDATE with the
captured request/response pair as integrity-sealed evidence.

Proof ceiling (core.compliance): read one authenticated response cross-origin
from a controlled page. We never go further.
"""
from __future__ import annotations

from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

name = "cors-hunter"
EVIL_ORIGIN = "https://omnitrix-poc.example"   # operator-controlled benign origin


class CORSHunter(Hunter):
    slug = "cors"
    cwe = "CWE-942"
    default_severity = Severity.MEDIUM

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest(
            method="GET", url=target,
            headers={"Origin": EVIL_ORIGIN, "User-Agent": "omnitrix-cors/1.0"},
        )

    def evaluate(self, request: HTTPRequest, response: HTTPResponse) -> Optional[dict]:
        h = {k.lower(): v for k, v in response.headers.items()}
        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "").lower() == "true"
        if not acao:
            return {"hit": False}

        reflected = acao.strip() == EVIL_ORIGIN
        wildcard = acao.strip() == "*"
        if reflected and acac:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": f"CORS: arbitrary origin reflected WITH credentials ({target_host(request.url)})",
                    "detail": f"ACAO reflected attacker origin '{EVIL_ORIGIN}' and "
                              f"Access-Control-Allow-Credentials: true. Cross-origin "
                              f"reads of authenticated responses are possible."}
        if reflected:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": f"CORS: arbitrary origin reflected ({target_host(request.url)})",
                    "detail": f"ACAO reflected attacker origin '{EVIL_ORIGIN}' "
                              f"(no credentials). Review for sensitive unauthenticated data."}
        if wildcard and acac:
            # Browsers block *+credentials, but it signals a broken policy.
            return {"hit": True, "severity": Severity.LOW,
                    "title": f"CORS: wildcard origin with credentials flag ({target_host(request.url)})",
                    "detail": "ACAO '*' alongside Allow-Credentials: true — "
                              "misconfigured policy; low direct impact."}
        return {"hit": False}


def target_host(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).hostname or url
