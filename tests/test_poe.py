"""POE / verbatim-quote verification tests."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import (
    Engagement, Finding, FindingStatus, Severity, ReviewStatus,
)
from core import lifecycle, poe
from engines.evidence import EvidenceEngine, HTTPRequest, HTTPResponse
from reporting.report import ReportBuilder, ReportBlocked


def _eng():
    return Engagement(name="acme", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


def _finding_with_evidence(quotes, body='{"id":7,"owner":"someone-else"}',
                           reviewed=True, validated=True):
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = Finding(engagement_id=e.engagement_id, title="IDOR", vuln_class="idor",
                severity=Severity.HIGH, target="https://app.target.test/api/7",
                evidence_quotes=quotes)
    req = HTTPRequest("GET", "https://app.target.test/api/7", {})
    resp = HTTPResponse(200, {"Content-Type": "application/json"}, body)
    res = engine.capture_from_pair(req, resp, f.finding_id, e.engagement_id)
    f.evidence.extend(res.evidence)
    if reviewed:
        for ev in f.evidence:
            ev.review_status = ReviewStatus.REVIEWED_SUPPORTING
    if validated:
        for st in (FindingStatus.TRIAGED, FindingStatus.EVIDENCE_CAPTURED,
                   FindingStatus.UNDER_REVIEW, FindingStatus.VALIDATED):
            lifecycle.transition(f, st)
    return e, f


def test_verified_confirmed_when_quote_in_primary_evidence():
    _, f = _finding_with_evidence(['"owner":"someone-else"'])
    r = poe.verify_finding(f)
    assert r["status"] == "verified" and r["poe"] == "confirmed"
    assert f.verification_status == "verified" and f.poe_level == "confirmed"


def test_refuted_when_quote_absent():
    _, f = _finding_with_evidence(['this string is not in the response'])
    r = poe.verify_finding(f)
    assert r["status"] == "refuted" and r["poe"] == "none"
    assert r["missing_quotes"]


def test_circumstantial_when_no_quotes():
    _, f = _finding_with_evidence([])
    r = poe.verify_finding(f)
    assert r["status"] == "unverified" and r["poe"] == "circumstantial"


def test_none_when_no_evidence():
    f = Finding(vuln_class="xss", evidence_quotes=["x"])
    r = poe.verify_finding(f)
    assert r["poe"] == "none"


def test_require_verified_blocks_unverified_report():
    e, f = _finding_with_evidence(['NOT PRESENT'])     # will refute
    rb = ReportBuilder([f], e, require_verified=True)
    assert rb.readiness()["ready"] is False
    try:
        rb.technical_report()
        assert False, "should be blocked"
    except ReportBlocked as ex:
        assert any("POE-verified" in b for b in ex.blockers)


def test_require_verified_passes_when_quote_present():
    e, f = _finding_with_evidence(['"owner":"someone-else"'])
    rb = ReportBuilder([f], e, require_verified=True)
    assert rb.readiness()["ready"] is True
    md = rb.technical_report()
    assert "Proof:" in md and "verified" in md


def test_default_report_unchanged_without_require_verified():
    # a validated+reviewed finding with no quotes still reports by default
    e, f = _finding_with_evidence([])
    assert ReportBuilder([f], e).readiness()["ready"] is True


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
