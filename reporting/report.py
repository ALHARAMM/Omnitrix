"""ReportBuilder — the readiness gate made into a deliverable.

A FINAL report renders only VALIDATED findings, and only when the engagement
passes the readiness gate (evidence complete, integrity-valid, reviewed, and
redacted). If it doesn't, the build raises ReportBlocked listing exactly what
is missing — unless draft=True, which renders a DRAFT-watermarked preview.

This is the hard boundary ARGUS described in prose and offensive-agent enforced
for evidence: here it governs the report artifact itself.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from schemas.engagement import Finding, FindingStatus, ReviewStatus
from core.review import engagement_readiness, check_evidence_completeness
from reporting import render


class ReportBlocked(Exception):
    def __init__(self, blockers: list[str]):
        self.blockers = blockers
        super().__init__("report blocked: " + "; ".join(blockers))


def _recompute_sha256(path: str) -> str | None:
    try:
        d = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                d.update(chunk)
        return d.hexdigest()
    except Exception:
        return None


class ReportBuilder:
    def __init__(self, findings, engagement=None, recon_result=None,
                 require_verified: bool = False):
        # accept a list of findings, an Engagement, or a state object
        if hasattr(findings, "findings"):
            engagement = engagement or findings
            self.findings = list(findings.findings)
        elif hasattr(findings, "engagement") and findings.engagement is not None:
            engagement = engagement or findings.engagement
            self.findings = list(findings.engagement.findings)
        else:
            self.findings = list(findings)
        self.engagement = engagement
        self.recon_result = recon_result
        # When True, a reportable finding must be POE-verified (verbatim quotes
        # present in its evidence) — the strictest, ARTEX-style gate. Off by
        # default so the plain readiness gate is unchanged.
        self.require_verified = require_verified

    # -- readiness --------------------------------------------------------

    def readiness(self) -> dict:
        r = engagement_readiness(self.findings)
        # Stricter at report time: unreviewed evidence on a reportable finding
        # blocks the FINAL report (human-review-before-report guarantee).
        if r["unreviewed_evidence"] > 0:
            r["blockers"].append(
                f"{r['unreviewed_evidence']} evidence item(s) awaiting human review")
            r["ready"] = False
        if self.require_verified:
            from core.poe import verify_finding
            from schemas.engagement import FindingStatus
            unverified = [f for f in self.findings
                          if f.status == FindingStatus.VALIDATED
                          and verify_finding(f)["status"] != "verified"]
            if unverified:
                r["blockers"].append(
                    f"{len(unverified)} validated finding(s) not POE-verified")
                r["ready"] = False
        return r

    # -- integrity appendix ----------------------------------------------

    def integrity_appendix(self) -> tuple[str, list[str]]:
        lines = ["## Evidence integrity", "",
                 "| Finding | Evidence | Recorded SHA-256 | Status |",
                 "|---|---|---|---|"]
        tamper: list[str] = []
        for f in self.findings:
            if f.status != FindingStatus.VALIDATED:
                continue
            for ev in f.evidence:
                actual = _recompute_sha256(ev.artifact_path) if ev.artifact_path else None
                if actual is None:
                    status = "MISSING"
                    tamper.append(f"{f.finding_id}/{ev.evidence_id}: artifact missing")
                elif ev.sha256 and actual != ev.sha256:
                    status = "TAMPERED"
                    tamper.append(f"{f.finding_id}/{ev.evidence_id}: SHA-256 mismatch")
                else:
                    status = "verified"
                lines.append(f"| `{f.finding_id}` | `{ev.evidence_id}` | "
                             f"`{(ev.sha256 or '')[:16]}…` | {status} |")
        return "\n".join(lines) + "\n", tamper

    # -- renderers --------------------------------------------------------

    def _header(self, title: str, draft: bool) -> list[str]:
        name = getattr(self.engagement, "name", "engagement")
        out = [f"# {title}: {name}"]
        if draft:
            out.append("\n> **DRAFT — not readiness-gated. Do not submit.**")
        if self.engagement is not None:
            out.append("")
            out.append(f"**Scope (in):** {', '.join(self.engagement.scope_in) or 'n/a'}")
        return out

    def technical_report(self, draft: bool = False) -> str:
        ready = self.readiness()
        if not draft and not ready["ready"]:
            raise ReportBlocked(ready["blockers"])

        reportable = sorted(
            [f for f in self.findings if f.status == FindingStatus.VALIDATED],
            key=render.severity_rank)
        counts = render.severity_counts(reportable)

        out = self._header("Technical report", draft and not ready["ready"])
        out += ["", "## Summary", "",
                "| Severity | Count |", "|---|---|"]
        for sev, n in counts.items():
            out.append(f"| {sev.capitalize()} | {n} |")
        out += ["", f"**Validated findings:** {len(reportable)} of "
                f"{len(self.findings)} total.", ""]

        if not reportable:
            out.append("_No validated findings to report yet._")
        for f in reportable:
            out.append(render.render_finding(f))
            out.append("")

        recon_md = render.render_recon(self.recon_result)
        if recon_md:
            out += ["", recon_md]

        appendix, tamper = self.integrity_appendix()
        out += ["", appendix]
        if tamper:
            out += ["> **Integrity warnings:**"] + [f"> - {t}" for t in tamper]

        out += ["", "---",
                "_Generated by Omnitrix. Findings require human review; "
                "nothing is auto-submitted._"]
        return "\n".join(out)

    def bug_bounty(self, finding_id: str, draft: bool = False) -> str:
        f = next((x for x in self.findings if x.finding_id == finding_id), None)
        if f is None:
            raise KeyError(f"finding {finding_id} not found")
        if not draft and f.status != FindingStatus.VALIDATED:
            raise ReportBlocked([f"finding {finding_id} is {f.status.value}, not validated"])
        check = check_evidence_completeness(f)
        if not draft and not check["complete"]:
            raise ReportBlocked(check["issues"])
        return render.render_bug_bounty(f)

    def persist(self, path: Path | str, draft: bool = False) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.technical_report(draft=draft), encoding="utf-8")
        return path
