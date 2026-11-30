"""Bindings for the extended (non-registry) hunters.

These fill coverage gaps beyond the core 22-class web-vuln tier. `get_extra`
returns the hunter class for a slug; `ALL_EXTRA` is the full map so the
autonomous engine / agents can run them too.
"""
from __future__ import annotations

from hunters.post_injection import PostBodyXSSHunter, PostBodySSTIHunter, PathSQLiHunter
from hunters.injection_extra import (
    NoSQLiHunter, PathTraversalHunter, LDAPInjectionHunter,
    CRLFHunter, HostHeaderHunter, MassAssignmentHunter,
)
from hunters.json_injection import (
    JsonSQLiHunter, JsonNoSQLiHunter, JsonSSTIHunter, JsonMassAssignHunter,
)

ALL_EXTRA = {
    "xss-post": PostBodyXSSHunter,
    "ssti-post": PostBodySSTIHunter,
    "sqli-path": PathSQLiHunter,
    "nosqli": NoSQLiHunter,
    "lfi": PathTraversalHunter,
    "ldap": LDAPInjectionHunter,
    "crlf": CRLFHunter,
    "host-header": HostHeaderHunter,
    "mass-assign": MassAssignmentHunter,
    # JSON-body injection (the real API surface)
    "json-sqli": JsonSQLiHunter,
    "json-nosqli": JsonNoSQLiHunter,
    "json-ssti": JsonSSTIHunter,
    "json-mass-assign": JsonMassAssignHunter,
}


def get_extra(slug: str):
    if slug not in ALL_EXTRA:
        raise KeyError(f"no extra hunter for slug '{slug}'")
    return ALL_EXTRA[slug]


def extra_slugs() -> list[str]:
    return sorted(ALL_EXTRA)
