"""Reporting layer tests — readiness gating, integrity, redaction. Offline."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import (
    Engagement, Finding, FindingStatus, Severity, ReviewStatus,
)
from core import lifecycle
from engines.evidence import EvidenceEngine, HTTPRequest, HTTPResponse
from reporting.report import ReportBuilder, ReportBlocked
from recon.orchestrator import ReconEngine


def _eng():
    return Engagement(name="acme", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


def _validated_finding(engine, e, reviewed=True):
    """Build a finding with real evidence and walk it to VALIDATED."""
    f = Finding(engagement_id=e.engagement_id, title="CORS reflects attacker origin",
                vuln_class="cors", cwe="CWE-942", severity=Severity.HIGH,
                target="https://app.target.test/api/me")
    req = HTTPRequest("GET", "https://app.target.test/api/me",
                      {"Origin": "https://evil", "Cookie": "session=secret"})
    resp = HTTPResponse(200, {"Access-Control-Allow-Origin": "https://evil"}, "data")
    res = engine.capture_from_pair(req, resp, f.finding_id, e.engagement_id)
    f.evidence.extend(res.evidence)
    if reviewed:
        for ev in f.evidence:
            ev.review_status = ReviewStatus.REVIEWED_SUPPORTING
    for st in (FindingStatus.TRIAGED, FindingStatus.EVIDENCE_CAPTURED,
               FindingStatus.UNDER_REVIEW, FindingStatus.VALIDATED):
        lifecycle.transition(f, st)
    return f


def test_final_report_blocked_when_findings_not_validated():
    e = _eng()
    f = Finding(engagement_id=e.engagement_id, status=FindingStatus.CANDIDATE,
                severity=Severity.HIGH, vuln_class="xss", target="https://app.target.test/")
    rb = ReportBuilder([f], e)
    try:
        rb.technical_report()
        assert False, "should be blocked"
    except ReportBlocked as ex:
        assert ex.blockers


def test_final_report_blocked_on_unreviewed_evidence():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = _validated_finding(engine, e, reviewed=False)   # evidence still PENDING
    rb = ReportBuilder([f], e)
    r = rb.readiness()
    assert r["ready"] is False
    assert any("awaiting human review" in b for b in r["blockers"])


def test_final_report_renders_when_ready():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = _validated_finding(engine, e)
    rb = ReportBuilder([f], e)
    assert rb.readiness()["ready"] is True
    md = rb.technical_report()
    assert "Technical report: acme" in md
    assert "CORS reflects attacker origin" in md
    assert "SHA-256" in md and "verified" in md
    # credential redacted in the embedded evidence
    assert "session=secret" not in md
    assert "DRAFT" not in md


def test_draft_renders_even_when_blocked():
    e = _eng()
    f = Finding(engagement_id=e.engagement_id, status=FindingStatus.CANDIDATE,
                severity=Severity.HIGH, vuln_class="xss", target="https://app.target.test/")
    md = ReportBuilder([f], e).technical_report(draft=True)
    assert "DRAFT" in md


def test_bug_bounty_single():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = _validated_finding(engine, e)
    md = ReportBuilder([f], e).bug_bounty(f.finding_id)
    assert md.startswith("# CORS reflects attacker origin")
    assert "Steps to reproduce" in md and "not auto-submitted" in md


def test_bug_bounty_blocked_if_not_validated():
    e = _eng()
    f = Finding(engagement_id=e.engagement_id, status=FindingStatus.CANDIDATE,
                vuln_class="xss", target="https://app.target.test/")
    try:
        ReportBuilder([f], e).bug_bounty(f.finding_id)
        assert False
    except ReportBlocked:
        pass


def test_recon_section_no_secret_leak():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = _validated_finding(engine, e)
    rec = ReconEngine(e)
    fake = "AKIA" + "Q" * 16
    rec.add_text(f"key={fake}", "repo")
    recon_result = rec.run()
    md = ReportBuilder([f], e, recon_result=recon_result).technical_report()
    assert "Passive recon" in md
    assert fake not in md                 # full secret never printed
    assert "aws_access_key" in md


def test_integrity_appendix_detects_tamper():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = _validated_finding(engine, e)
    # tamper with a persisted artifact after the hash was recorded
    art = Path(f.evidence[0].artifact_path)
    art.write_text(art.read_text() + "\nTAMPERED", encoding="utf-8")
    appendix, tamper = ReportBuilder([f], e).integrity_appendix()
    assert tamper and "TAMPERED" in appendix


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn(); passed += 1; print(f"  PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
