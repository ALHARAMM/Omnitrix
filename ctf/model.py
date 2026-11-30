"""CTF data models."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Flag:
    value: str
    technique: str                # "path-idor" | "path-sqli" | "post-body-xss" | ...
    vuln_class: str               # registry slug for learning (idor/sqli/xss/...)
    url: str = ""
    captured_at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CTFResult:
    target: str
    flags: list[Flag] = field(default_factory=list)
    techniques_tried: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def values(self) -> list[str]:
        return [f.value for f in self.flags]

    def summary(self) -> dict:
        return {"target": self.target, "flags": len(self.flags),
                "by_technique": {t: sum(1 for f in self.flags if f.technique == t)
                                 for t in sorted({f.technique for f in self.flags})}}

    def to_dict(self) -> dict:
        return {"target": self.target, "flags": [f.to_dict() for f in self.flags],
                "techniques_tried": self.techniques_tried, "notes": self.notes,
                "summary": self.summary()}
