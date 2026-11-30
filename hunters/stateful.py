"""Stateful / multi-step hunters.

Two single-response precondition hunters (Deserialization, WebSocket) plus
three that genuinely require active multi-request confirmation and therefore
set requires_multistep=True and expose an operator plan() for the Burp path:
Request Smuggling, Race Condition, blind/OOB RCE.
"""
from __future__ import annotations

import re
from typing import Optional

from schemas.engagement import Severity
from engines.evidence import HTTPRequest, HTTPResponse
from hunters.base import Hunter


class DeserHunter(Hunter):
    """Detects serialized-object magic in cookies/response — the precondition
    for insecure deserialization. Confirmation uses a benign OOB/sleep gadget."""
    slug = "deser"
    cwe = "CWE-502"
    default_severity = Severity.HIGH
    _MAGIC = {
        "rO0": "Java (base64 serialized)",
        "AAEAAAD": ".NET BinaryFormatter",
        "gASV": "Python pickle",
        "O:": "PHP serialized object",
        "BZh": "bzip2-wrapped blob",
    }

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-deser/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        blob = " ".join([v for k, v in response.headers.items()
                         if k.lower() == "set-cookie"]) + " " + (response.body or "")
        for sig, label in self._MAGIC.items():
            if sig in blob:
                return {"hit": True, "severity": Severity.MEDIUM,
                        "title": f"Deserialization precondition: {label} blob present",
                        "detail": f"A '{label}' serialized marker ('{sig}…') is "
                                  f"exposed to the client. If it is deserialized "
                                  f"server-side, confirm with a benign OOB/sleep "
                                  f"gadget — never a shell payload."}
        return {"hit": False}


class WebSocketHunter(Hunter):
    """Flags that the app uses WebSockets (Upgrade header / ws:// in body) so the
    operator can test message tampering / cross-site hijacking in their own
    session. New class — neither source tool covered it."""
    slug = "websocket"
    cwe = "CWE-1385"
    default_severity = Severity.LOW
    _WS_REF = re.compile(r"(?i)(wss?://|new\s+WebSocket\s*\()")

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": "omnitrix-ws/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        h = {k.lower(): v.lower() for k, v in response.headers.items()}
        upgrade_ws = "websocket" in h.get("upgrade", "")
        in_body = bool(self._WS_REF.search(response.body or ""))
        if upgrade_ws or in_body:
            return {"hit": True, "severity": Severity.LOW,
                    "title": "WebSocket surface present",
                    "detail": "The app exposes a WebSocket endpoint. Test for "
                              "missing origin checks (cross-site WebSocket hijack) "
                              "and message tampering — in your own session only."}
        return {"hit": False}


class _MultistepHunter(Hunter):
    requires_multistep = True

    def build_probe(self, target: str) -> HTTPRequest:
        return HTTPRequest("GET", target, {"User-Agent": f"omnitrix-{self.slug}/1.0"})

    def evaluate(self, request, response) -> Optional[dict]:
        return {"hit": False}   # never reached; hunt() short-circuits


class SmugglingHunter(_MultistepHunter):
    slug = "smuggling"
    cwe = "CWE-444"
    default_severity = Severity.HIGH

    def plan(self, target: str) -> list[str]:
        return [
            f"[{self.slug}] Active, multi-step — drive via Burp-MCP:",
            "1. Baseline timing of a normal request to establish the mean RTT.",
            "2. Send a CL.TE / TE.CL / H2.CL / CL.0 probe with a crafted body.",
            "3. Measure the differential delay or self-request poisoning on the "
            "next request (timing + self-request differential ONLY).",
            "4. capture_from_pair() the proving request/response; stop — no "
            "cross-user requests.",
        ]


class SSRFHunter(_MultistepHunter):
    """Server-Side Request Forgery — confirmation is an OOB callback, so
    multi-step. Proof ceiling: OOB callback / reachability proof only; never
    extract cloud credentials, never pivot to internal services."""
    slug = "ssrf"
    cwe = "CWE-918"
    default_severity = Severity.HIGH

    def plan(self, target: str) -> list[str]:
        return [
            f"[{self.slug}] Active, multi-step — drive via Burp-MCP:",
            "1. Find URL-accepting params (url=, next=, image=, webhook=, "
            "callback=) from the surface inventory.",
            "2. Point one at a Burp-Collaborator / controlled OOB host and watch "
            "for the inbound DNS/HTTP hit (reachability proof).",
            "3. If an internal/metadata host is reachable, STOP at proof — never "
            "read cloud credentials or pivot.",
            "4. capture_from_pair() the proving request + the OOB interaction.",
        ]


class RaceHunter(_MultistepHunter):
    slug = "race"
    cwe = "CWE-362"
    default_severity = Severity.HIGH

    def plan(self, target: str) -> list[str]:
        return [
            f"[{self.slug}] Active, multi-step — drive via Burp-MCP:",
            "1. Identify a limit-enforcing action (coupon, withdraw, vote).",
            "2. Fire the minimum N concurrent requests (single-packet attack).",
            "3. Confirm the limit was bypassed exactly once to prove the break; "
            "do not repeat for gain.",
            "4. capture_from_pair() the concurrent set + the broken-state response.",
        ]


class RCEHunter(_MultistepHunter):
    """OS command injection — blind/time/OOB confirmation only, so multi-step."""
    slug = "rce"
    cwe = "CWE-78"
    default_severity = Severity.CRITICAL

    def plan(self, target: str) -> list[str]:
        return [
            f"[{self.slug}] Active, multi-step — drive via Burp-MCP:",
            "1. Inject a benign time-delay payload (e.g. `;sleep 7`) into each "
            "candidate parameter and measure the differential.",
            "2. Or use an OOB callback (Collaborator) for blind confirmation.",
            "3. On a positive, run a single `id` or `hostname` — never a reverse "
            "shell, never persistence.",
            "4. capture_from_pair() the proving exchange and stop.",
        ]
