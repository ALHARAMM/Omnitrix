"""Scope guard — every active operation validates against authorized scope
BEFORE execution. Scope-first is a hard rule inherited from offensive-agent.

Supports exact hosts and leading-wildcard patterns (``*.example.com``).
Out-of-scope entries always win over in-scope wildcards.
"""
from __future__ import annotations

from urllib.parse import urlparse

from schemas.engagement import Engagement


def _host(target: str) -> str:
    if "://" not in target:
        target = "https://" + target
    return (urlparse(target).hostname or "").lower()


def _matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().strip()
    if pattern.startswith("*."):
        suffix = pattern[1:]            # ".example.com"
        return host == pattern[2:] or host.endswith(suffix)
    return host == pattern


def in_scope(engagement: Engagement, target: str) -> tuple[bool, str]:
    """Return (allowed, reason). Out-of-scope is checked first and wins."""
    host = _host(target)
    if not host:
        return False, "could not parse a host from target"
    for pat in engagement.scope_out:
        if _matches(host, _host(pat) or pat):
            return False, f"{host} matches out-of-scope rule '{pat}'"
    for pat in engagement.scope_in:
        if _matches(host, _host(pat) or pat):
            return True, f"{host} matches in-scope rule '{pat}'"
    return False, f"{host} is not covered by any in-scope rule"


def assert_in_scope(engagement: Engagement, target: str) -> None:
    allowed, reason = in_scope(engagement, target)
    if not allowed:
        raise PermissionError(f"SCOPE BLOCK: {reason}")
