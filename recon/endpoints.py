"""Sensitive-endpoint classifier (passive).

Scans a URL corpus you already have (surface inventory, gau/waymore archive
dump) for exposed-file patterns. Pure classification — a live probe of each hit
is a separate, gated step (recon.sources / httpx).
"""
from __future__ import annotations

import re

from recon.model import ExposedEndpoint

# category -> (pattern, severity)
_RULES: list[tuple[str, re.Pattern, str]] = [
    ("dotenv", re.compile(r"(?i)/\.env(\.[a-z]+)?(\?|$)"), "critical"),
    ("git", re.compile(r"(?i)/\.git/(HEAD|config|index)(\?|$)"), "high"),
    ("svn", re.compile(r"(?i)/\.svn/(entries|wc\.db)(\?|$)"), "high"),
    ("aws_creds", re.compile(r"(?i)/\.aws/credentials(\?|$)"), "critical"),
    ("ssh_key", re.compile(r"(?i)/\.ssh/(id_rsa|id_dsa|authorized_keys)(\?|$)"), "critical"),
    ("config_file", re.compile(r"(?i)/(config|configuration|settings)\.(php|json|yml|yaml|xml|ini)(\?|$)"), "high"),
    ("wp_config", re.compile(r"(?i)/wp-config\.php(\.(bak|old|save|txt))?(\?|$)"), "critical"),
    ("backup", re.compile(r"(?i)/[^?\s]*\.(sql|bak|backup|old|tar\.gz|tgz|zip|rar|7z)(\?|$)"), "high"),
    ("swagger", re.compile(r"(?i)/(swagger(-ui)?(\.json|\.yaml)?|api-docs|openapi\.(json|yaml))(/|\?|$)"), "medium"),
    ("actuator", re.compile(r"(?i)/actuator/(env|health|heapdump|beans|configprops)(\?|$)"), "high"),
    ("phpinfo", re.compile(r"(?i)/(phpinfo|info)\.php(\?|$)"), "medium"),
    ("ds_store", re.compile(r"(?i)/\.DS_Store(\?|$)"), "low"),
    ("htpasswd", re.compile(r"(?i)/\.ht(passwd|access)(\?|$)"), "high"),
    ("dockerfile", re.compile(r"(?i)/(Dockerfile|docker-compose\.ya?ml)(\?|$)"), "low"),
    ("secrets_file", re.compile(r"(?i)/(secrets?|credentials?)\.(json|ya?ml|txt|env)(\?|$)"), "high"),
]


def scan_exposed(urls) -> list[ExposedEndpoint]:
    out: list[ExposedEndpoint] = []
    seen: set[str] = set()
    for url in urls or []:
        for category, rx, sev in _RULES:
            if rx.search(url or ""):
                key = f"{category}:{url}"
                if key in seen:
                    continue
                seen.add(key)
                out.append(ExposedEndpoint(url=url, category=category, severity=sev))
                break
    return out
