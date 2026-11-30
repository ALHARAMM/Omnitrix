"""DOM-based XSS static analyzer (Phase 1).

Finds dangerous source → sink data flows in JavaScript without a browser. This is
the static half of DOM-XSS detection: it identifies user-controlled sources
reaching dangerous sinks (a strong lead). Actual EXECUTION confirmation is the
browser's job (adapters.browser / Playwright) — a static flow is a candidate,
not a confirmed XSS.

Pure stdlib (regex); deterministic and testable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# user-controlled sources
SOURCES = {
    "location.search": r"location\s*\.\s*search",
    "location.hash": r"location\s*\.\s*hash",
    "location.href": r"location\s*\.\s*href",
    "document.URL": r"document\s*\.\s*URL\b",
    "document.referrer": r"document\s*\.\s*referrer",
    "window.name": r"window\s*\.\s*name\b",
    "document.cookie": r"document\s*\.\s*cookie",
    "postMessage": r"addEventListener\s*\(\s*['\"]message['\"]",
    "URLSearchParams": r"new\s+URLSearchParams",
}
# dangerous sinks
SINKS = {
    "innerHTML": r"\.\s*innerHTML\s*=",
    "outerHTML": r"\.\s*outerHTML\s*=",
    "document.write": r"document\s*\.\s*write(ln)?\s*\(",
    "eval": r"\beval\s*\(",
    "Function": r"\bnew\s+Function\s*\(|\bFunction\s*\(",
    "setTimeout_str": r"setTimeout\s*\(\s*['\"]",
    "setInterval_str": r"setInterval\s*\(\s*['\"]",
    "insertAdjacentHTML": r"insertAdjacentHTML\s*\(",
    "jquery_html": r"\$\([^)]*\)\s*\.\s*html\s*\(",
    "location_assign": r"location\s*\.\s*(href|assign|replace)\s*=|\blocation\s*=",
    "script_src": r"\.\s*src\s*=",
}

_ASSIGN = re.compile(r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")


@dataclass
class DomFlow:
    source: str
    sink: str
    line: int
    snippet: str
    confidence: str = "medium"


def _found(patterns, text):
    return [name for name, rx in patterns.items() if re.search(rx, text)]


def analyze_js(js: str) -> list[DomFlow]:
    """Return source→sink flows. Two signals:
    1. direct: a sink call whose argument references a source inline.
    2. tainted var: `x = <source>` then a sink uses `x`."""
    flows: list[DomFlow] = []
    lines = (js or "").splitlines()

    # 1. tainted variables: name -> source
    tainted: dict[str, str] = {}
    for m in _ASSIGN.finditer(js or ""):
        name, rhs = m.group(1), m.group(2)
        srcs = _found(SOURCES, rhs)
        if srcs:
            tainted[name] = srcs[0]

    for i, line in enumerate(lines, 1):
        sinks = _found(SINKS, line)
        if not sinks:
            continue
        srcs_inline = _found(SOURCES, line)
        # direct source→sink on the same line
        for sk in sinks:
            if srcs_inline:
                flows.append(DomFlow(srcs_inline[0], sk, i, line.strip()[:120], "high"))
                continue
            # tainted variable used in the sink line
            used = [v for v in tainted if re.search(r"\b" + re.escape(v) + r"\b", line)]
            if used:
                flows.append(DomFlow(tainted[used[0]], sk, i, line.strip()[:120], "medium"))
    return flows


def analyze_postmessage(js: str) -> list[DomFlow]:
    """Flag a message listener whose handler reaches a dangerous sink (no origin
    check nearby is an extra risk signal)."""
    out = []
    for m in re.finditer(r"addEventListener\s*\(\s*['\"]message['\"][\s\S]{0,400}", js or ""):
        block = m.group(0)
        sinks = _found(SINKS, block)
        has_origin_check = bool(re.search(r"\.origin\b", block))
        for sk in sinks:
            conf = "medium" if has_origin_check else "high"
            out.append(DomFlow("postMessage", sk, js[:m.start()].count("\n") + 1,
                               block.split("\n", 1)[0][:120], conf))
    return out
