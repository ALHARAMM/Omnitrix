"""Optional external recon tools — all guarded, all passive.

If a binary is missing or a call fails, each returns ([], note) and the recon
run continues. Network/tool calls are OFF unless the orchestrator enables them,
so unit tests and CI never reach out. Mirrors surface.sources.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import urllib.request

from recon.model import Secret, BucketCandidate, TakeoverCandidate
from recon.secrets import detect_secrets


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def from_trufflehog_fs(path: str, timeout: int = 300) -> tuple[list[Secret], str]:
    """Verified-secret scan of a local path via trufflehog (if installed)."""
    if not tool_available("trufflehog"):
        return [], "trufflehog not installed — using built-in regex scanner"
    try:
        r = subprocess.run(["trufflehog", "filesystem", path, "--results=verified",
                            "--json", "--no-update"], capture_output=True, text=True,
                           timeout=timeout)
        out: list[Secret] = []
        for line in r.stdout.splitlines():
            try:
                j = json.loads(line)
            except Exception:
                continue
            raw = j.get("Raw") or ""
            # reuse our redaction path; never store the raw value
            out.extend(detect_secrets(raw, source=j.get("SourceName", "trufflehog")))
            if not raw and j.get("DetectorName"):
                out.append(Secret(kind=j["DetectorName"].lower(), preview="[verified]",
                                  fingerprint="", source="trufflehog", verified=True))
        return out, "ok"
    except Exception as e:
        return [], f"trufflehog failed: {e}"


def verify_bucket_s3(candidate: BucketCandidate, timeout: int = 15) -> tuple[BucketCandidate, str]:
    """List-only recheck via the AWS CLI (--no-sign-request). NEVER GetObject."""
    if not tool_available("aws"):
        return candidate, "aws cli not installed — ownership unknown"
    try:
        r = subprocess.run(["aws", "s3api", "list-objects-v2", "--no-sign-request",
                            "--bucket", candidate.name, "--max-items", "1"],
                           capture_output=True, text=True, timeout=timeout)
        candidate.listable = "yes" if r.returncode == 0 else "no"
        return candidate, "ok"
    except Exception as e:
        return candidate, f"aws recheck failed: {e}"


def from_crtsh(domain: str, timeout: int = 30) -> tuple[list[str], str]:
    """Passive subdomain enumeration from crt.sh (Cert Transparency)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "omnitrix-recon/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rows = json.loads(resp.read().decode("utf-8", "replace"))
        subs = sorted({r.get("name_value", "").lstrip("*.").strip()
                       for r in rows if r.get("name_value")})
        return [s for s in subs if s], "ok"
    except Exception as e:
        return [], f"crt.sh failed: {e}"
