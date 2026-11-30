"""Subdomain-takeover fingerprint matcher (passive).

Given (subdomain, CNAME) pairs you've ALREADY resolved, match the CNAME target
against a built-in table of takeover-prone services (a small can-i-take-over-xyz
subset). A match is a CANDIDATE only — body-recheck confirmation is a separate
step, and Omnitrix never claims the dangling endpoint.
"""
from __future__ import annotations

import re

from recon.model import TakeoverCandidate

# service -> CNAME-target substring/suffix that routes to it
_FINGERPRINTS: list[tuple[str, re.Pattern]] = [
    ("github-pages", re.compile(r"(?i)\.github\.io$")),
    ("heroku", re.compile(r"(?i)\.herokuapp\.com$|\.herokudns\.com$")),
    ("aws-s3", re.compile(r"(?i)\.s3[.-][a-z0-9-]*\.amazonaws\.com$|\.s3\.amazonaws\.com$")),
    ("aws-cloudfront", re.compile(r"(?i)\.cloudfront\.net$")),
    ("azure", re.compile(r"(?i)\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$")),
    ("fastly", re.compile(r"(?i)\.fastly\.net$")),
    ("surge", re.compile(r"(?i)\.surge\.sh$")),
    ("bitbucket", re.compile(r"(?i)\.bitbucket\.io$")),
    ("ghost", re.compile(r"(?i)\.ghost\.io$")),
    ("readthedocs", re.compile(r"(?i)\.readthedocs\.io$")),
    ("wordpress", re.compile(r"(?i)\.wordpress\.com$")),
    ("shopify", re.compile(r"(?i)\.myshopify\.com$")),
    ("zendesk", re.compile(r"(?i)\.zendesk\.com$")),
    ("pantheon", re.compile(r"(?i)\.pantheonsite\.io$")),
    ("netlify", re.compile(r"(?i)\.netlify\.(app|com)$")),
]


def match_takeover(subdomain: str, cname: str) -> TakeoverCandidate | None:
    cname = (cname or "").strip().rstrip(".")
    if not cname:
        return None
    for service, rx in _FINGERPRINTS:
        if rx.search(cname):
            return TakeoverCandidate(subdomain=subdomain.strip().rstrip("."),
                                     cname=cname, service=service)
    return None


def scan_takeovers(pairs) -> list[TakeoverCandidate]:
    """pairs: iterable of (subdomain, cname)."""
    out: list[TakeoverCandidate] = []
    seen: set[str] = set()
    for sub, cname in pairs or []:
        c = match_takeover(sub, cname)
        if c and c.subdomain not in seen:
            seen.add(c.subdomain)
            out.append(c)
    return out
