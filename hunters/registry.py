"""Hunter registry — the full web-vuln swarm.

16 classes carried over from ARGUS + 6 that NEITHER source tool covered as a
dedicated hunter (cors, csrf, clickjacking, cache-poisoning,
prototype-pollution, websocket).

Each entry is declarative metadata; a concrete hunter (see hunters/base.py and
hunters/cors_hunter.py as the reference implementation) binds to a slug here.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HunterSpec:
    slug: str
    name: str
    cwe: str
    source: str          # argus | new
    transport: str       # "burp|direct"


REGISTRY: dict[str, HunterSpec] = {s.slug: s for s in [
    # --- carried from ARGUS -------------------------------------------------
    HunterSpec("access-control", "Access Control (IDOR/BOLA/BFLA/mass-assign)", "CWE-639", "argus", "burp|direct"),
    HunterSpec("xss", "Cross-Site Scripting", "CWE-79", "argus", "burp|direct"),
    HunterSpec("sqli", "SQL Injection", "CWE-89", "argus", "burp|direct"),
    HunterSpec("ssrf", "Server-Side Request Forgery", "CWE-918", "argus", "burp|direct"),
    HunterSpec("ssti", "Server-Side Template Injection", "CWE-1336", "argus", "burp|direct"),
    HunterSpec("rce", "OS Command Injection", "CWE-78", "argus", "burp|direct"),
    HunterSpec("xxe", "XML External Entity", "CWE-611", "argus", "burp|direct"),
    HunterSpec("oauth", "OAuth 2.0 / OIDC Flaws", "CWE-287", "argus", "burp|direct"),
    HunterSpec("jwt", "JWT Authentication Bypass", "CWE-347", "argus", "burp|direct"),
    HunterSpec("smuggling", "HTTP Request Smuggling", "CWE-444", "argus", "burp"),
    HunterSpec("race", "Race Condition / TOCTOU", "CWE-362", "argus", "burp"),
    HunterSpec("upload", "File Upload Bypass", "CWE-434", "argus", "burp|direct"),
    HunterSpec("redirect", "Open Redirect", "CWE-601", "argus", "burp|direct"),
    HunterSpec("graphql", "GraphQL Security", "CWE-285", "argus", "burp|direct"),
    HunterSpec("deser", "Insecure Deserialization", "CWE-502", "argus", "burp"),
    HunterSpec("idor", "IDOR (alias of access-control)", "CWE-639", "argus", "burp|direct"),
    # --- NEW in Omnitrix (gap in both sources) --------------------------------
    HunterSpec("cors", "CORS Misconfiguration", "CWE-942", "new", "direct|burp"),
    HunterSpec("csrf", "Cross-Site Request Forgery", "CWE-352", "new", "direct|burp"),
    HunterSpec("clickjacking", "Clickjacking / UI Redress", "CWE-1021", "new", "direct"),
    HunterSpec("cache-poisoning", "Web Cache Poisoning", "CWE-444", "new", "burp|direct"),
    HunterSpec("prototype-pollution", "Prototype Pollution (client+server)", "CWE-1321", "new", "direct|burp"),
    HunterSpec("websocket", "WebSocket Security", "CWE-1385", "new", "burp"),
]}


def list_slugs() -> list[str]:
    return sorted(REGISTRY)


def new_classes() -> list[str]:
    return sorted(s.slug for s in REGISTRY.values() if s.source == "new")
