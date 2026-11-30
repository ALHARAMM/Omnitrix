"""CTF-mode compliance gate.

Flag capture is active exploitation — fine on an intentionally-vulnerable lab
you are authorized to solve, NOT on a production or bug-bounty target. This gate
unlocks CTF mode ONLY when BOTH hold:

  1. engagement.engagement_type == "ctf"
  2. the target host is a known training/lab platform (LAB_HOSTS), OR the
     operator set engagement.ctf_authorized = True (an explicit attestation that
     this specific host is an authorized lab).

The ALWAYS_OFF list (DoS, brute force, etc.) still applies. Never set
engagement_type='ctf' or ctf_authorized=True against a real target.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from core.compliance import ALWAYS_OFF

# Known intentionally-vulnerable training platforms. Subdomain matches count.
LAB_HOSTS = (
    "hacker101.com",            # Hacker101 CTF (ctf.hacker101.com)
    "web-security-academy.net", # PortSwigger Web Security Academy
    "portswigger-labs.net",
    "hackthebox.com", "hackthebox.eu", "htb.", "hackthebxox.com",
    "tryhackme.com", "thm.",
    "pentesterlab.com",
    "root-me.org",
    "vulnhub.com",
    "ctfd.io", "ctf.",          # common CTF platform subdomains/paths
    "picoctf.org", "play.picoctf.org",
    "juice-shop", "localhost", "127.0.0.1", "::1",  # local lab installs
)


@dataclass
class CTFGateDecision:
    allowed: bool
    reasons: list[str]

    def __bool__(self) -> bool:
        return self.allowed


def _host(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    return (urlparse(url).hostname or "").lower()


def is_lab_host(url: str) -> bool:
    host = _host(url)
    if not host:
        return False
    return any(lab in host for lab in LAB_HOSTS)


def ctf_gate(engagement, url: str, technique: str = "") -> CTFGateDecision:
    reasons: list[str] = []
    if getattr(engagement, "engagement_type", "bugbounty") != "ctf":
        reasons.append("engagement_type is not 'ctf' (flag capture stays off)")
    if not is_lab_host(url) and not getattr(engagement, "ctf_authorized", False):
        reasons.append(f"'{_host(url)}' is not a known lab host and "
                       f"ctf_authorized is not set")
    if technique in ALWAYS_OFF:
        reasons.append(f"'{technique}' is on the ALWAYS_OFF list")
    return CTFGateDecision(allowed=not reasons, reasons=reasons or ["ok"])
