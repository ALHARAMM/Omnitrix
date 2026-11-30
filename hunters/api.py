"""API-layer hunters: GraphQL, OAuth, JWT, Prototype Pollution."""
from __future__ import annotations

import base64
import json
import re
from typing import Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter

MARKER = "0mn1tr1xAPI"


def _set_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query))
    q[name] = value
    return urlunparse(parts._replace(query=urlencode(q)))


class GraphQLHunter(Hunter):
    """Detect that introspection is enabled — the gateway to schema-level
    abuse. Proof ceiling: introspection / auth-bypass proof, no bulk extraction."""
    slug = "graphql"
    cwe = "CWE-285"
    default_severity = Severity.MEDIUM
    QUERY = '{"query":"{__schema{types{name}}}"}'

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("POST", target,
                           {"Content-Type": "application/json",
                            "User-Agent": "omnitrix-gql/1.0"},
                           body=self.QUERY)

    def evaluate(self, request, response) -> Optional[dict]:
        body = response.body or ""
        if '"__schema"' in body or '"types"' in body and "name" in body:
            try:
                data = json.loads(body)
                ok = "__schema" in json.dumps(data.get("data", {}))
            except Exception:
                ok = "__schema" in body
            if ok:
                return {"hit": True, "severity": Severity.MEDIUM,
                        "title": "GraphQL introspection enabled",
                        "detail": "The endpoint answered an introspection query and "
                                  "returned the schema. Review for auth-bypass on "
                                  "sensitive fields; do not bulk-extract data."}
        return {"hit": False}


class OAuthHunter(Hunter):
    """Weak redirect_uri validation on an authorize endpoint: swap in a
    controlled redirect_uri and see if it is accepted/echoed. Proof ceiling:
    redirect to a controlled domain, never steal real tokens."""
    slug = "oauth"
    cwe = "CWE-287"
    default_severity = Severity.HIGH
    CONTROLLED = "https://omnitrix-poc.example/cb"

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", _set_param(target, "redirect_uri", self.CONTROLLED),
                           {"User-Agent": "omnitrix-oauth/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        h = {k.lower(): v for k, v in response.headers.items()}
        loc = h.get("location", "")
        if 300 <= response.status_code < 400 and self.CONTROLLED in loc:
            return {"hit": True, "severity": Severity.HIGH,
                    "title": "OAuth: arbitrary redirect_uri accepted",
                    "detail": f"The authorize endpoint redirected to the controlled "
                              f"redirect_uri '{self.CONTROLLED}'. Token/code leakage "
                              f"risk — demonstrate only to a controlled domain."}
        return {"hit": False}


class JWTHunter(Hunter):
    """Passively inspect any JWT the server issues (Set-Cookie / body) for weak
    algorithms. Proof ceiling: forge a token for your OWN account only."""
    slug = "jwt"
    cwe = "CWE-347"
    default_severity = Severity.HIGH
    _JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-jwt/1.0"})

    def _decode_alg(self, token: str) -> Optional[str]:
        try:
            header_b64 = token.split(".")[0]
            header_b64 += "=" * (-len(header_b64) % 4)
            hdr = json.loads(base64.urlsafe_b64decode(header_b64))
            return str(hdr.get("alg", "")).lower()
        except Exception:
            return None

    def evaluate(self, request, response) -> Optional[dict]:
        blob = (response.body or "") + " " + " ".join(response.headers.values())
        for token in self._JWT_RE.findall(blob):
            alg = self._decode_alg(token)
            if alg in ("none", "hs256"):
                sev = Severity.HIGH if alg == "none" else Severity.MEDIUM
                return {"hit": True, "severity": sev,
                        "title": f"JWT weak algorithm: alg={alg}",
                        "detail": f"Server-issued JWT uses alg '{alg}'. "
                                  + ("'none' may allow unsigned forgery. "
                                     if alg == "none" else
                                     "HS256 is brute-forceable if the secret is weak. ")
                                  + "Forge only a token for your OWN account."}
        return {"hit": False}


class PrototypePollutionHunter(Hunter):
    """Server-side prototype pollution: send a __proto__ marker in JSON and look
    for it reflected into a merged object. Proof ceiling: property-set proof
    only, no gadget chain."""
    slug = "prototype-pollution"
    cwe = "CWE-1321"
    default_severity = Severity.HIGH
    BODY = json.dumps({"__proto__": {MARKER: MARKER}, "x": 1})

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("POST", target,
                           {"Content-Type": "application/json",
                            "User-Agent": "omnitrix-pp/1.0"},
                           body=self.BODY)

    def evaluate(self, request, response) -> Optional[dict]:
        # A reflected marker on a key that was not sent at top level suggests the
        # payload polluted the object prototype and leaked back.
        body = response.body or ""
        if MARKER in body:
            return {"hit": True, "severity": Severity.MEDIUM,
                    "title": "Prototype pollution: __proto__ marker reflected",
                    "detail": f"A __proto__-nested marker ('{MARKER}') appeared in "
                              f"the response, suggesting unsafe recursive merge. "
                              f"Confirm a single polluted property — no gadget chain."}
        return {"hit": False}
