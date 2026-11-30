"""External scanner integration layer (Phase 9) — guarded + normalizing.

Omnitrix stays an orchestrator, not a scanner wrapper: these adapters run a tool
only if installed, parse its output into normalized candidate findings, and tag
the source. Scanner results are CANDIDATES — never auto-confirmed. The PARSERS
are pure and unit-tested; running the tools needs them installed + scope/approval.
"""
from __future__ import annotations

import json
import shutil
import subprocess


def available(tool: str) -> bool:
    return shutil.which(tool) is not None


def _norm(tool, name, severity, url, evidence="", extra=None) -> dict:
    return {"source": tool, "name": name, "severity": (severity or "info").lower(),
            "url": url, "evidence": evidence, "confirmed": False, "extra": extra or {}}


# -- parsers (pure; testable with sample output) ----------------------------

def parse_nuclei_jsonl(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        info = j.get("info", {})
        out.append(_norm("nuclei", info.get("name") or j.get("template-id", "nuclei"),
                         info.get("severity"), j.get("matched-at") or j.get("host", ""),
                         evidence=j.get("matcher-name", ""),
                         extra={"template": j.get("template-id")}))
    return out


def parse_dalfox_json(text: str) -> list[dict]:
    out = []
    try:
        data = json.loads(text or "[]")
    except Exception:
        return out
    for j in data if isinstance(data, list) else []:
        out.append(_norm("dalfox", j.get("type", "XSS"), j.get("severity", "medium"),
                         j.get("data") or j.get("url", ""),
                         evidence=j.get("evidence", ""),
                         extra={"param": j.get("param"), "cwe": j.get("cwe")}))
    return out


def parse_httpx_jsonl(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        out.append(_norm("httpx", "live endpoint", "info", j.get("url", ""),
                         evidence=f"status={j.get('status_code')} tech={j.get('tech')}",
                         extra={"title": j.get("title"), "webserver": j.get("webserver")}))
    return out


# -- guarded runners (no-op + note if the tool is missing) ------------------

def run_nuclei(target: str, templates="http/exposures/,http/misconfiguration/",
               rps: int = 10, timeout: int = 300) -> tuple[list[dict], str]:
    if not available("nuclei"):
        return [], "nuclei not installed — skipped"
    try:
        r = subprocess.run(["nuclei", "-u", target, "-jsonl", "-silent",
                            "-rate-limit", str(rps), "-t", templates],
                           capture_output=True, text=True, timeout=timeout)
        return parse_nuclei_jsonl(r.stdout), "ok"
    except Exception as e:
        return [], f"nuclei failed: {e}"


def run_dalfox(url: str, timeout: int = 180) -> tuple[list[dict], str]:
    if not available("dalfox"):
        return [], "dalfox not installed — skipped"
    try:
        r = subprocess.run(["dalfox", "url", url, "--format", "json", "--silence"],
                           capture_output=True, text=True, timeout=timeout)
        return parse_dalfox_json(r.stdout), "ok"
    except Exception as e:
        return [], f"dalfox failed: {e}"


def run_sqlmap(url: str, timeout: int = 300) -> tuple[list[dict], str]:
    if not available("sqlmap"):
        return [], "sqlmap not installed — skipped"
    try:
        r = subprocess.run(["sqlmap", "-u", url, "--batch", "--level", "1",
                            "--risk", "1", "--flush-session"],
                           capture_output=True, text=True, timeout=timeout)
        hit = "is vulnerable" in r.stdout or "sqlmap identified" in r.stdout
        findings = [_norm("sqlmap", "SQL injection", "high", url,
                          evidence="sqlmap confirmed injectable")] if hit else []
        return findings, "ok"
    except Exception as e:
        return [], f"sqlmap failed: {e}"
