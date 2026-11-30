"""Pure-stdlib extractors: pull endpoints + parameters out of raw material.

No third-party deps — html.parser, re, json, urllib only. Each returns
``Endpoint`` objects; the builder turns them into classified InjectionPoints.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qsl

from surface.model import Endpoint

# URLs embedded in JS / text (quoted absolute or root-relative paths).
_JS_URL_RE = re.compile(r"""['"`]((?:https?:)?//[^'"`\s]+|/[A-Za-z0-9_\-/.]{2,}(?:\?[^'"`\s]*)?)['"`]""")
_FETCH_RE = re.compile(r"""(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete|ajax)|open)\s*\(\s*['"`]([^'"`]+)['"`]""")


def extract_from_url(url: str, source: str = "manual") -> Endpoint:
    parts = urlparse(url)
    params = tuple(k for k, _ in parse_qsl(parts.query))
    return Endpoint(url=url, method="GET", params=params, source=source)


class _FormParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.forms: list[Endpoint] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            action = a.get("action", "")
            url = urljoin(self.base_url, action) if action else self.base_url
            self._cur = {"url": url, "method": (a.get("method", "GET") or "GET").upper(),
                         "params": [], "enctype": a.get("enctype", "")}
        elif tag in ("input", "textarea", "select", "button") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["params"].append(name)
            if tag == "input" and a.get("type", "").lower() == "file":
                self._cur["enctype"] = "multipart/form-data"

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            ct = self._cur["enctype"] or (
                "application/x-www-form-urlencoded" if self._cur["method"] != "GET" else "")
            self.forms.append(Endpoint(
                url=self._cur["url"], method=self._cur["method"],
                params=tuple(self._cur["params"]), content_type=ct, source="form"))
            self._cur = None


def extract_forms(html: str, base_url: str) -> list[Endpoint]:
    p = _FormParser(base_url)
    try:
        p.feed(html or "")
    except Exception:
        pass
    return p.forms


def extract_urls_from_js(js: str, base_url: str) -> list[Endpoint]:
    found: set[str] = set()
    for rx in (_FETCH_RE, _JS_URL_RE):
        for m in rx.findall(js or ""):
            cand = m if isinstance(m, str) else m[0]
            if not cand or cand.startswith(("data:", "mailto:", "tel:", "javascript:")):
                continue
            if cand.startswith("//"):
                cand = "https:" + cand
            found.add(urljoin(base_url, cand))
    out = []
    for u in sorted(found):
        parts = urlparse(u)
        params = tuple(k for k, _ in parse_qsl(parts.query))
        out.append(Endpoint(url=u, method="GET", params=params, source="js"))
    return out


def extract_from_openapi(spec: str | dict, base_url: str = "") -> list[Endpoint]:
    """Parse an OpenAPI/Swagger JSON doc into endpoints + their params."""
    try:
        doc = spec if isinstance(spec, dict) else json.loads(spec)
    except Exception:
        return []
    servers = doc.get("servers") or []
    root = base_url or (servers[0].get("url", "") if servers else "")
    out: list[Endpoint] = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            params = []
            for p in (op.get("parameters") or []) if isinstance(op, dict) else []:
                if isinstance(p, dict) and p.get("name"):
                    params.append(p["name"])
            ct = ""
            rb = op.get("requestBody", {}) if isinstance(op, dict) else {}
            content = (rb.get("content") or {}) if isinstance(rb, dict) else {}
            if "application/json" in content:
                ct = "application/json"
            elif "application/xml" in content:
                ct = "application/xml"
            out.append(Endpoint(url=urljoin(root + "/", path.lstrip("/")) if root else path,
                                method=method.upper(), params=tuple(params),
                                content_type=ct, source="openapi"))
    return out
