"""Optional passive discovery sources.

Every source is guarded: if the external binary is missing or the network call
fails/stalls, it returns [] and records a note — the surface build never breaks
because a tool isn't installed. This is the ARGUS passive-recon idea wired to
Omnitrix's typed Endpoint model, fully offline-safe.

Network/tool sources are OFF unless explicitly enabled by the caller, so unit
tests and CI never reach out.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import urllib.request
from urllib.parse import urlparse, parse_qsl

from surface.model import Endpoint


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _to_endpoints(urls, source: str) -> list[Endpoint]:
    out, seen = [], set()
    for u in urls:
        u = (u or "").strip()
        if not u or u in seen:
            continue
        seen.add(u)
        parts = urlparse(u)
        params = tuple(k for k, _ in parse_qsl(parts.query))
        out.append(Endpoint(url=u, method="GET", params=params, source=source))
    return out


def from_gau(domain: str, timeout: int = 60) -> tuple[list[Endpoint], str]:
    """Archived URLs via the `gau` binary (Wayback+CC+OTX+URLScan). Passive."""
    if not tool_available("gau"):
        return [], "gau not installed — skipped"
    try:
        r = subprocess.run(["gau", "--subs", domain], capture_output=True,
                           text=True, timeout=timeout)
        return _to_endpoints(r.stdout.splitlines(), "archive"), "ok"
    except Exception as e:
        return [], f"gau failed: {e}"


def from_katana(seed_url: str, timeout: int = 90) -> tuple[list[Endpoint], str]:
    """Live crawl via ProjectDiscovery `katana`. ACTIVE — caller must gate."""
    if not tool_available("katana"):
        return [], "katana not installed — skipped"
    try:
        r = subprocess.run(["katana", "-u", seed_url, "-silent", "-jc"],
                           capture_output=True, text=True, timeout=timeout)
        return _to_endpoints(r.stdout.splitlines(), "crawl"), "ok"
    except Exception as e:
        return [], f"katana failed: {e}"


def from_wayback_cdx(domain: str, timeout: int = 30,
                     limit: int = 5000) -> tuple[list[Endpoint], str]:
    """Archived URLs straight from the Wayback CDX API (no binary needed).

    Passive — hits a public archive aggregator, never the target. OFF unless
    called explicitly.
    """
    url = (f"http://web.archive.org/cdx/search/cdx?url={domain}/*"
           f"&output=json&fl=original&collapse=urlkey&limit={limit}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "omnitrix-surface/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rows = json.loads(resp.read().decode("utf-8", "replace"))
        urls = [row[0] for row in rows[1:]] if rows and isinstance(rows, list) else []
        return _to_endpoints(urls, "archive"), "ok"
    except Exception as e:
        return [], f"wayback cdx failed: {e}"
