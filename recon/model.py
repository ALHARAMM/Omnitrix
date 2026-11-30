"""Recon data models.

A `Secret` NEVER carries its full value — only a redacted preview + a SHA-256
fingerprint. This enforces the standing rule (ARGUS + compliance) that
credentials are never persisted by the tool.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass
class Secret:
    kind: str                     # "aws_access_key", "github_pat", ...
    preview: str                  # redacted, e.g. "AKIA****...**7Q"
    fingerprint: str              # sha256(full)[:16] — for dedup, not reversible
    source: str = ""              # where it was found (repo path / url / "js")
    line: int = 0
    verified: bool = False        # only true if a verifier confirmed it live
    severity: str = "high"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class BucketCandidate:
    name: str
    provider: str                 # s3 | gcs | azure
    url: str
    ownership: str = "unknown"    # unknown | owned | unowned
    listable: str = "unknown"     # unknown | yes | no (verify step only)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TakeoverCandidate:
    subdomain: str
    cname: str
    service: str                  # matched fingerprint service
    confidence: str = "candidate" # candidate | confirmed (body recheck)
    ownership: str = "unknown"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ExposedEndpoint:
    url: str
    category: str                 # "dotenv", "git", "swagger", ...
    severity: str = "medium"
    verified: bool = False        # live-probe is a separate, gated step

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ReconResult:
    secrets: list[Secret] = field(default_factory=list)
    buckets: list[BucketCandidate] = field(default_factory=list)
    takeovers: list[TakeoverCandidate] = field(default_factory=list)
    exposed: list[ExposedEndpoint] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {"secrets": len(self.secrets), "buckets": len(self.buckets),
                "takeovers": len(self.takeovers), "exposed": len(self.exposed)}

    def to_dict(self) -> dict:
        return {"secrets": [s.to_dict() for s in self.secrets],
                "buckets": [b.to_dict() for b in self.buckets],
                "takeovers": [t.to_dict() for t in self.takeovers],
                "exposed": [e.to_dict() for e in self.exposed],
                "notes": self.notes, "summary": self.summary()}
