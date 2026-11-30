"""Slug → concrete Hunter class bindings for the full 22-class swarm.

``get_hunter(slug)`` is the single entry point the orchestrator / .claude
commands use to instantiate a hunter.
"""
from __future__ import annotations

from hunters.registry import REGISTRY
from hunters.cors_hunter import CORSHunter
from hunters.reflection import XSSHunter, OpenRedirectHunter, SSTIHunter
from hunters.injection import SQLiHunter, XXEHunter
from hunters.headers import ClickjackingHunter, CSRFHunter, CachePoisoningHunter
from hunters.api import GraphQLHunter, OAuthHunter, JWTHunter, PrototypePollutionHunter
from hunters.access import AccessControlHunter, IDORHunter, UploadHunter
from hunters.stateful import (
    DeserHunter, WebSocketHunter, SmugglingHunter, RaceHunter, RCEHunter, SSRFHunter,
)

BINDINGS = {
    "cors": CORSHunter,
    "xss": XSSHunter,
    "redirect": OpenRedirectHunter,
    "ssti": SSTIHunter,
    "sqli": SQLiHunter,
    "xxe": XXEHunter,
    "clickjacking": ClickjackingHunter,
    "csrf": CSRFHunter,
    "cache-poisoning": CachePoisoningHunter,
    "graphql": GraphQLHunter,
    "oauth": OAuthHunter,
    "jwt": JWTHunter,
    "prototype-pollution": PrototypePollutionHunter,
    "access-control": AccessControlHunter,
    "idor": IDORHunter,
    "upload": UploadHunter,
    "deser": DeserHunter,
    "websocket": WebSocketHunter,
    "smuggling": SmugglingHunter,
    "race": RaceHunter,
    "rce": RCEHunter,
    "ssrf": SSRFHunter,
}


def get_hunter(slug: str):
    """Return the Hunter class bound to a registry slug."""
    if slug not in BINDINGS:
        raise KeyError(f"no hunter bound for slug '{slug}'")
    return BINDINGS[slug]


def unbound_slugs() -> list[str]:
    """Registry slugs that still lack a concrete implementation."""
    return sorted(set(REGISTRY) - set(BINDINGS))
