"""Engagement state persistence with atomic JSON writes.

Single-operator tool: a file is all we need, but writes are atomic (temp +
os.replace) so a crash mid-write never corrupts the engagement record.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from schemas.engagement import Engagement, Finding, Evidence, now


class EngagementState:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.engagement: Engagement | None = None

    # -- persistence -------------------------------------------------------

    def save(self) -> None:
        if self.engagement is None:
            raise ValueError("no engagement loaded")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(self.engagement.to_dict(), indent=2)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(data)
            os.replace(tmp, self.path)       # atomic on POSIX + Windows
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def set_engagement(self, engagement: Engagement) -> None:
        self.engagement = engagement

    # -- mutation (used by hunters + evidence engine) ----------------------

    def add_finding(self, finding: Finding) -> None:
        self.engagement.findings.append(finding)

    def get_finding(self, finding_id: str) -> Finding | None:
        for f in self.engagement.findings:
            if f.finding_id == finding_id:
                return f
        return None

    def add_evidence_to_finding(self, finding_id: str, evidence: Evidence) -> None:
        f = self.get_finding(finding_id)
        if f is None:
            raise KeyError(f"finding {finding_id} not found")
        evidence.finding_id = finding_id
        evidence.engagement_id = self.engagement.engagement_id
        f.evidence.append(evidence)
        f.updated_at = now()
