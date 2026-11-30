"""Ownership verifier — ARGUS's positive-proof, 3-check chain.

An asset (bucket name, subdomain, IP) is reportable only if ownership is
POSITIVELY proven and the verdict is fresh (<= 30 days). Three independent,
indirect checks — none touches the asset directly:

  1. scope override — the asset is a subdomain under an in-scope wildcard.
  2. DNS chain     — the asset resolves/CNAMEs into a confirmed in-scope domain.
  3. GitHub        — the asset appears in the program's own public code.
  4. Wayback       — the asset is referenced on archived program-owned pages.

Checks 2–4 are injectable callables (offline-testable); the guarded network
defaults are opt-in. Verdicts are cached with a timestamp; a stale verdict is
treated as UNKNOWN by the report gate.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path


class Verdict(str, Enum):
    OWNED = "owned"
    UNOWNED = "unowned"
    UNKNOWN = "unknown"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CheckResult:
    name: str
    signal: str                   # "owned" | "none" | "error" | "skipped"
    detail: str = ""


@dataclass
class OwnershipVerdict:
    asset: str
    program: str
    verdict: Verdict
    checks: list[CheckResult] = field(default_factory=list)
    fetched_at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d

    @staticmethod
    def from_dict(d: dict) -> "OwnershipVerdict":
        return OwnershipVerdict(
            asset=d["asset"], program=d.get("program", ""),
            verdict=Verdict(d.get("verdict", "unknown")),
            checks=[CheckResult(**c) for c in d.get("checks", [])],
            fetched_at=d.get("fetched_at", _now()))


def _host(asset: str) -> str:
    a = asset.strip().lower()
    if "://" in a:
        from urllib.parse import urlparse
        a = urlparse(a).hostname or a
    return a


class OwnershipVerifier:
    def __init__(self, engagement=None, cache_dir: Path | str = "memory/ownership-cache",
                 dns_resolve=None, gh_search=None, wayback_search=None,
                 max_age_days: int = 30):
        self.engagement = engagement
        self.cache_dir = Path(cache_dir)
        self.dns_resolve = dns_resolve          # asset -> list[str] of CNAME/IP targets
        self.gh_search = gh_search              # (asset, program) -> bool
        self.wayback_search = wayback_search    # (asset, domains) -> bool
        self.max_age_days = max_age_days

    # -- cache ------------------------------------------------------------

    def _key(self, program: str, asset: str) -> str:
        return hashlib.sha1(f"{program}:{asset}".encode()).hexdigest()[:16]

    def _cache_path(self, program: str, asset: str) -> Path:
        return self.cache_dir / f"{self._key(program, asset)}.json"

    def load_cached(self, program: str, asset: str) -> OwnershipVerdict | None:
        p = self._cache_path(program, asset)
        if not p.exists():
            return None
        try:
            return OwnershipVerdict.from_dict(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            return None

    def _save(self, v: OwnershipVerdict) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._cache_path(v.program, v.asset).write_text(
            json.dumps(v.to_dict(), indent=2), encoding="utf-8")

    def is_fresh(self, v: OwnershipVerdict) -> bool:
        try:
            ts = datetime.fromisoformat(v.fetched_at)
        except Exception:
            return False
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - ts).days <= self.max_age_days

    # -- checks -----------------------------------------------------------

    def _in_scope_domains(self, extra=None) -> list[str]:
        doms = list(extra or [])
        if self.engagement is not None:
            doms += [_host(s).lstrip("*.") for s in self.engagement.scope_in]
        return [d for d in doms if d]

    def check_scope(self, asset: str) -> CheckResult:
        if self.engagement is None:
            return CheckResult("scope", "skipped", "no engagement")
        from core.scope import in_scope
        host = _host(asset)
        ok, reason = in_scope(self.engagement, host)
        return CheckResult("scope", "owned" if ok else "none", reason)

    def check_dns(self, asset: str, domains) -> CheckResult:
        if self.dns_resolve is None:
            return CheckResult("dns", "skipped", "no resolver configured")
        try:
            targets = [t.lower().rstrip(".") for t in (self.dns_resolve(asset) or [])]
        except Exception as e:
            return CheckResult("dns", "error", str(e))
        for t in targets:
            for d in domains:
                if t == d or t.endswith("." + d):
                    return CheckResult("dns", "owned", f"{asset} -> {t} (in-scope {d})")
        return CheckResult("dns", "none", f"targets={targets}")

    def check_github(self, asset: str, program: str) -> CheckResult:
        if self.gh_search is None:
            return CheckResult("github", "skipped", "no gh_search configured")
        try:
            return CheckResult("github", "owned" if self.gh_search(asset, program) else "none")
        except Exception as e:
            return CheckResult("github", "error", str(e))

    def check_wayback(self, asset: str, domains) -> CheckResult:
        if self.wayback_search is None:
            return CheckResult("wayback", "skipped", "no wayback_search configured")
        try:
            return CheckResult("wayback", "owned" if self.wayback_search(asset, domains) else "none")
        except Exception as e:
            return CheckResult("wayback", "error", str(e))

    # -- verify -----------------------------------------------------------

    def verify(self, asset: str, program: str = "", in_scope_domains=None,
               use_cache: bool = True) -> OwnershipVerdict:
        if use_cache:
            cached = self.load_cached(program, asset)
            if cached and self.is_fresh(cached):
                return cached

        domains = self._in_scope_domains(in_scope_domains)
        checks = [
            self.check_scope(asset),
            self.check_dns(asset, domains),
            self.check_github(asset, program),
            self.check_wayback(asset, domains),
        ]
        # positive-proof model: any single "owned" signal proves ownership.
        verdict = Verdict.OWNED if any(c.signal == "owned" for c in checks) else Verdict.UNKNOWN
        v = OwnershipVerdict(asset=asset, program=program, verdict=verdict, checks=checks)
        if use_cache:
            self._save(v)
        return v

    # -- report gate ------------------------------------------------------

    def reportable(self, asset: str, program: str = "", in_scope_domains=None) -> tuple[bool, str]:
        """True only if ownership is OWNED and the verdict is fresh."""
        v = self.verify(asset, program, in_scope_domains)
        if v.verdict != Verdict.OWNED:
            return False, f"ownership {v.verdict.value} — not reportable"
        if not self.is_fresh(v):
            return False, "ownership verdict is stale (> max_age_days)"
        proof = next((c for c in v.checks if c.signal == "owned"), None)
        return True, f"owned via {proof.name if proof else '?'}"

    # -- candidate wiring -------------------------------------------------

    def tag_takeover(self, candidate, program: str = "") -> "object":
        v = self.verify(candidate.subdomain, program)
        candidate.ownership = v.verdict.value
        return candidate

    def tag_bucket(self, candidate, program: str = "") -> "object":
        v = self.verify(candidate.name, program)
        candidate.ownership = v.verdict.value
        return candidate


# --------------------------------------------------------------------------
# Guarded network defaults (opt-in: pass these to OwnershipVerifier)
# --------------------------------------------------------------------------

def gh_code_search(asset: str, program: str) -> bool:
    """True if `asset` appears in the program's public GitHub code (needs `gh`)."""
    import shutil, subprocess
    if not shutil.which("gh") or not program:
        return False
    try:
        r = subprocess.run(
            ["gh", "search", "code", asset, "--owner", program, "--limit", "1",
             "--json", "path"],
            capture_output=True, text=True, timeout=30)
        return r.returncode == 0 and r.stdout.strip() not in ("", "[]")
    except Exception:
        return False


def wayback_presence(asset: str, domains) -> bool:
    """True if `asset` is referenced in Wayback archives of a program domain."""
    import urllib.request
    for d in domains or []:
        url = (f"http://web.archive.org/cdx/search/cdx?url={d}/*&output=json"
               f"&fl=original&collapse=urlkey&limit=2000&filter=original:.*{asset}.*")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "omnitrix/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                rows = json.loads(resp.read().decode("utf-8", "replace"))
            if rows and len(rows) > 1:
                return True
        except Exception:
            continue
    return False
