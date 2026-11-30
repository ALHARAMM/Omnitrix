"""GraphQL deep testing (Phase 7) — beyond introspection.

Builds the probes and analyzes responses for the GraphQL-specific issues:
introspection, batching abuse, alias-based rate-limit/brute amplification, query
depth/complexity, and field/object-level authorization. Pure query generation +
response analysis (stdlib); sending goes through the normal transport/gate.
"""
from __future__ import annotations

import json
import re

INTROSPECTION = (
    '{"query":"{__schema{queryType{name} types{name fields{name}}}}"}'
)


def batch_query(query: str, count: int = 10) -> str:
    """A JSON array of the same query — tests batching limits / amplification."""
    return json.dumps([{"query": query} for _ in range(count)])


def alias_query(field: str, args: str, count: int = 50) -> str:
    """One document with many aliases of the same field — bypasses naive
    per-request rate limiting (e.g. OTP/login brute via aliases)."""
    aliases = " ".join(f"a{i}: {field}{args}" for i in range(count))
    return json.dumps({"query": "{ " + aliases + " }"})


def depth_query(depth: int = 15, field: str = "self") -> str:
    """A deeply nested query to probe for missing depth/complexity limits."""
    inner = field
    for _ in range(depth):
        inner = f"{field} {{ {inner} }}"
    return json.dumps({"query": "{ " + inner + " }"})


def field_authz_probe(sensitive_field: str) -> str:
    """Request a sensitive field as a low-privilege identity; if returned, that's
    broken field-level authorization."""
    return json.dumps({"query": "{ " + sensitive_field + " }"})


# -- response analysis -------------------------------------------------------

def introspection_enabled(resp_body: str) -> bool:
    try:
        data = json.loads(resp_body or "{}").get("data", {})
        return "__schema" in json.dumps(data)
    except Exception:
        return "__schema" in (resp_body or "")


def batching_allowed(resp_body: str) -> bool:
    """A JSON array response (one result per batched op) means batching ran."""
    try:
        data = json.loads(resp_body or "")
        return isinstance(data, list) and len(data) > 1
    except Exception:
        return False


def alias_executed(resp_body: str, count: int) -> bool:
    """Count distinct a0..aN aliases that returned data (amplification proof)."""
    try:
        data = json.loads(resp_body or "{}").get("data", {}) or {}
        got = sum(1 for k in data if re.fullmatch(r"a\d+", k))
        return got >= max(2, count // 2)
    except Exception:
        return False


def field_exposed(resp_body: str, sensitive_field: str) -> bool:
    try:
        data = json.loads(resp_body or "{}").get("data", {}) or {}
        return sensitive_field.split("(")[0].strip() in data and data.get(
            sensitive_field.split("(")[0].strip()) not in (None, [], {})
    except Exception:
        return False


def analyze(introspection_resp="", batch_resp="", alias_resp="", alias_count=50,
            sensitive_field="", field_resp="") -> list[dict]:
    """Roll up the probes into candidate issues (qualifying ones only)."""
    issues = []
    if introspection_resp and introspection_enabled(introspection_resp):
        issues.append({"kind": "introspection", "severity": "low",
                       "detail": "schema introspection is enabled"})
    if batch_resp and batching_allowed(batch_resp):
        issues.append({"kind": "batching", "severity": "medium",
                       "detail": "query batching allowed — rate-limit/brute amplification"})
    if alias_resp and alias_executed(alias_resp, alias_count):
        issues.append({"kind": "alias-abuse", "severity": "medium",
                       "detail": "alias amplification executed — bypasses per-request limits"})
    if sensitive_field and field_resp and field_exposed(field_resp, sensitive_field):
        issues.append({"kind": "field-authz", "severity": "high",
                       "detail": f"sensitive field '{sensitive_field}' returned without authorization"})
    return issues
