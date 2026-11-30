"""Map an observed input to the vuln classes worth testing against it.

Pure heuristics over parameter names, HTTP method, content-type, and path —
the same signal a human triager uses to decide "this `next=` is worth an open
redirect + SSRF probe". Output slugs are validated against the hunter registry.
"""
from __future__ import annotations

import re

from hunters.registry import REGISTRY

# param-name substring -> candidate classes
_PARAM_RULES: list[tuple[re.Pattern, tuple[str, ...]]] = [
    (re.compile(r"(?i)(redirect|return|returnurl|next|dest|destination|continue|goto|redir)"),
     ("redirect", "ssrf", "oauth")),
    (re.compile(r"(?i)(url|uri|link|src|href|feed|image|img|webhook|callback|proxy|fetch|load|open|path|host|port|site|domain)"),
     ("ssrf", "redirect")),
    (re.compile(r"(?i)(^id$|_id$|uid|user|account|owner|order|invoice|doc|document|file|number|^no$|pid|ref)"),
     ("access-control", "idor", "sqli")),
    (re.compile(r"(?i)(^q$|query|search|^s$|keyword|term|filter|sort|order|category|cat|page|where|column)"),
     ("sqli", "xss")),
    (re.compile(r"(?i)(name|message|msg|comment|text|title|subject|content|body|desc|description|note)"),
     ("xss", "ssti")),
    (re.compile(r"(?i)(template|tmpl|format|pattern|expr)"),
     ("ssti", "xss")),
    (re.compile(r"(?i)(client_id|redirect_uri|response_type|scope|state|code_challenge)"),
     ("oauth",)),
    (re.compile(r"(?i)(file|upload|attachment|avatar|photo|document|import)"),
     ("upload",)),
    (re.compile(r"(?i)(__proto__|constructor|prototype)"),
     ("prototype-pollution",)),
]

# path substring -> classes that apply to the whole endpoint
_PATH_RULES: list[tuple[re.Pattern, tuple[str, ...]]] = [
    (re.compile(r"(?i)/graphql"), ("graphql",)),
    (re.compile(r"(?i)/(oauth|authorize|connect|sso)"), ("oauth",)),
    (re.compile(r"(?i)/(api|rest|v\d+)/"), ("access-control", "cors")),
    (re.compile(r"(?i)/(upload|files?|import|attachment)"), ("upload",)),
    (re.compile(r"(?i)/(ws|socket|realtime|live)"), ("websocket",)),
]

# classes worth testing on (almost) every reachable endpoint
_ALWAYS_GET_HTML = ("clickjacking", "cache-poisoning", "cors")
_ALWAYS_POST = ("csrf",)

_PRIORITY = {
    "rce": 5, "sqli": 5, "ssrf": 5, "deser": 5, "ssti": 5,
    "access-control": 4, "idor": 4, "xxe": 4, "oauth": 4, "upload": 4,
    "xss": 3, "jwt": 3, "prototype-pollution": 3, "graphql": 3,
    "smuggling": 3, "race": 3, "websocket": 2,
    "redirect": 2, "cors": 2, "csrf": 2, "cache-poisoning": 1, "clickjacking": 1,
}


def _valid(slugs) -> list[str]:
    return [s for s in dict.fromkeys(slugs) if s in REGISTRY]


def classify_param(name: str) -> list[str]:
    hits: list[str] = []
    for rx, classes in _PARAM_RULES:
        if rx.search(name or ""):
            hits.extend(classes)
    return _valid(hits)


def classify_path(url: str) -> list[str]:
    hits: list[str] = []
    for rx, classes in _PATH_RULES:
        if rx.search(url or ""):
            hits.extend(classes)
    return _valid(hits)


def classify_endpoint(url: str, method: str = "GET",
                      content_type: str = "", html: bool = False) -> list[str]:
    """Endpoint-level classes (independent of a specific parameter)."""
    hits = list(classify_path(url))
    if method.upper() == "GET" and html:
        hits.extend(_ALWAYS_GET_HTML)
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        hits.extend(_ALWAYS_POST)
    if "xml" in (content_type or "").lower():
        hits.append("xxe")
    if "json" in (content_type or "").lower():
        hits.append("prototype-pollution")
    return _valid(hits)


def priority_for(slugs) -> int:
    return max((_PRIORITY.get(s, 1) for s in slugs), default=1)
