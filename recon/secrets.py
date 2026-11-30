"""Passive secret scanner.

Runs over text you ALREADY have (cloned repo files, archived JS, config dumps)
— it never fetches from the target. Every hit is redacted to a preview + a
SHA-256 fingerprint; the raw secret is never returned or stored.
"""
from __future__ import annotations

import hashlib
import re

from recon.model import Secret

# (kind, compiled pattern). Patterns target high-signal, low-false-positive creds.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github_pat", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_+-]{40,}")),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("db_uri_with_password", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@[^\s/]+")),
    ("generic_secret_assignment", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"][^'\"\s]{10,}['\"]")),
]


def _redact(match: str) -> str:
    if len(match) <= 8:
        return match[0] + "****"
    return f"{match[:4]}****{match[-3:]}"


def _fingerprint(match: str) -> str:
    return hashlib.sha256(match.encode("utf-8")).hexdigest()[:16]


def detect_secrets(text: str, source: str = "") -> list[Secret]:
    """Scan text; return redacted Secret records (full value never retained)."""
    out: list[Secret] = []
    seen: set[str] = set()
    for i, line in enumerate((text or "").splitlines(), start=1):
        for kind, rx in _PATTERNS:
            for m in rx.finditer(line):
                raw = m.group(0)
                fp = _fingerprint(raw)
                if fp in seen:
                    continue
                seen.add(fp)
                sev = "critical" if kind in ("aws_access_key", "private_key",
                                             "stripe_secret", "db_uri_with_password") else "high"
                out.append(Secret(kind=kind, preview=_redact(raw), fingerprint=fp,
                                  source=source, line=i, severity=sev))
    return out


def scan_files(paths, read_bytes: int = 2_000_000) -> list[Secret]:
    """Scan local files you already hold (e.g. a shallow repo clone)."""
    import pathlib
    found: list[Secret] = []
    for p in paths:
        p = pathlib.Path(p)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:read_bytes]
        except Exception:
            continue
        found.extend(detect_secrets(text, source=str(p)))
    return found
