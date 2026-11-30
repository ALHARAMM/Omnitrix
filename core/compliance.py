"""Compliance gate + proof ceilings.

ARGUS enforced these as prose in each subagent's Step 0. Omnitrix makes them
executable: every hunter calls ``gate()`` before sending anything active, and
``PROOF_CEILING`` is the machine-readable stop line per vuln class.
"""
from __future__ import annotations

from dataclasses import dataclass

from schemas.engagement import Engagement
from core.scope import in_scope


@dataclass
class GateDecision:
    allowed: bool
    reasons: list[str]

    def __bool__(self) -> bool:
        return self.allowed


# Always-off, regardless of flags. Mirrors ARGUS "Always off" + webvuln-compliance.
ALWAYS_OFF = (
    "denial-of-service", "brute-force", "destructive-mutation",
    "data-exfiltration-beyond-proof", "attacking-real-users",
)

# Per-class stop line. A hunter confirms the vuln, captures ONE evidence pair,
# and stops — it never weaponizes.
PROOF_CEILING: dict[str, str] = {
    "idol": "read ONE adjacent object; never enumerate",
    "idor": "read ONE adjacent object; never enumerate",
    "access-control": "access ONE unauthorized object/function; never enumerate",
    "xss": "alert(document.domain) in your own session only",
    "sqli": "boolean-diff or time-delay or version() read; never dump tables",
    "ssrf": "OOB callback / reachability proof; never extract cloud creds",
    "ssti": "arithmetic eval proof (e.g. 7*7); never read sensitive files",
    "rce": "single id/hostname; never reverse shell",
    "xxe": "OOB callback or /etc/hostname; never sensitive files",
    "oauth": "redirect to a controlled domain; never steal real tokens",
    "jwt": "forge a token for your OWN account only",
    "smuggling": "timing + self-request differential only",
    "race": "minimum concurrent requests to prove the break",
    "upload": "benign marker file; never a live webshell",
    "redirect": "redirect to a controlled benign domain",
    "graphql": "introspection / auth-bypass proof; no bulk extraction",
    "deser": "benign OOB/sleep gadget; never a shell payload",
    "cors": "read one authenticated response cross-origin from a controlled page",
    "csrf": "state change in a controlled test account only",
    "clickjacking": "framing PoC page; no real-user interaction",
    "cache-poisoning": "self-targeted cache key only; never poison shared cache",
    "prototype-pollution": "property-set proof (e.g. polluted.marker); no gadget chain",
    "websocket": "message tamper in your own session; no cross-user action",
}


def gate(engagement: Engagement, target: str, vuln_class: str,
         active: bool = True) -> GateDecision:
    reasons: list[str] = []
    allowed = in_scope(engagement, target)[0]
    if not allowed:
        reasons.append(f"target '{target}' is out of scope")
    if active:
        if not engagement.automated_tools_allowed:
            reasons.append("automated_tools_allowed is false (passive only)")
        if engagement.explicit_scanner_ban:
            reasons.append("explicit_scanner_ban is set")
        if not engagement.safe_harbor:
            reasons.append("no safe_harbor on this engagement")
    if vuln_class in ALWAYS_OFF:
        reasons.append(f"'{vuln_class}' is on the ALWAYS_OFF list")
    return GateDecision(allowed=not reasons, reasons=reasons or ["ok"])


def proof_ceiling(vuln_class: str) -> str:
    return PROOF_CEILING.get(vuln_class, "confirm only; capture one evidence pair; stop")
