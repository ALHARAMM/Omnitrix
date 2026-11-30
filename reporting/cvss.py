"""CVSS v3.1 base-score engine (pure stdlib).

Parses/builds a CVSS:3.1 vector and computes the base score + severity per the
official specification. Never assign a score without stating the metric choices
(the vector IS the explanation).
"""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}
# PR depends on Scope
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}

_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_SEVERITY = [(0.0, "None"), (0.1, "Low"), (4.0, "Medium"), (7.0, "High"), (9.0, "Critical")]


def severity(score: float) -> str:
    label = "None"
    for lo, name in _SEVERITY:
        if score >= lo:
            label = name
    return label


def _roundup(x: float) -> float:
    # CVSS 3.1 roundup: ceil to one decimal place (with float-noise guard)
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    v = vector.strip()
    if v.upper().startswith("CVSS:3"):
        v = v.split("/", 1)[1]
    out = {}
    for part in v.split("/"):
        if ":" in part:
            k, val = part.split(":", 1)
            out[k.upper()] = val.upper()
    missing = [m for m in _METRICS if m not in out]
    if missing:
        raise ValueError(f"vector missing base metrics: {missing}")
    return out


def base_score(vector: str) -> dict:
    """Return {score, severity, vector} for a CVSS:3.1 base vector."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"
    pr_tab = _PR_C if scope_changed else _PR_U

    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr_tab[m["PR"]] * _UI[m["UI"]]

    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _roundup(min(1.08 * (impact + expl), 10))
    else:
        score = _roundup(min(impact + expl, 10))

    norm = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _METRICS)
    return {"score": round(score, 1), "severity": severity(score), "vector": norm,
            "impact": round(impact, 2), "exploitability": round(expl, 2)}


def build_vector(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N") -> str:
    return (f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}"
            f"/C:{c}/I:{i}/A:{a}").upper().replace("CVSS:3.1", "CVSS:3.1", 1)


# Reasonable default vectors per vuln class (operator must review, not gospel).
_CLASS_VECTORS = {
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "json-sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rce": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "ssrf": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
    "idor": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    "access-control": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "lfi": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "ssti": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "xxe": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
    "open-redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
    "cors": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
    "nosqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "json-sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "csrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
    "graphql": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    "websocket": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
    "business-logic": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "oauth": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
}


def suggest_for_class(vuln_class: str) -> dict | None:
    v = _CLASS_VECTORS.get(vuln_class)
    return base_score(v) if v else None
