"""Phase 6/7/11: WebSocket deep, SAML, MFA/reset, CVSS-in-report."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Finding, FindingStatus, Severity, ReviewStatus
from engines.evidence import EvidenceEngine, HTTPRequest, HTTPResponse
from core import lifecycle
from hunters import websocket_deep
from authz import saml, mfa_reset
from reporting.report import ReportBuilder


# ---- WebSocket deep --------------------------------------------------------

def test_cswsh_detected():
    r = websocket_deep.detect_cswsh(101, auth_via_cookie=True)
    assert r["cswsh"] is True
    assert websocket_deep.detect_cswsh(403, True)["cswsh"] is False
    assert websocket_deep.detect_cswsh(101, False)["cswsh"] is False


def test_ws_handshake_headers():
    h = websocket_deep.handshake_headers("wss://x.test/ws", cookie="s=1")
    assert h["Origin"].startswith("https://omnitrix") and h["Cookie"] == "s=1"
    assert h["Upgrade"] == "websocket"


def test_ws_message_mutations():
    muts = websocket_deep.message_mutations('{"action":"get","id":1}')
    assert any('"is_admin": true' in m or '"is_admin":true' in m.replace(" ", "") for m in muts)
    assert any("$ne" in m for m in muts)


# ---- SAML ------------------------------------------------------------------

def test_saml_unsigned_flagged():
    xml = '<Response><Assertion><Subject>x</Subject></Assertion></Response>'
    a = saml.analyze(xml)
    kinds = {i["kind"] for i in a["issues"]}
    assert "unsigned" in kinds


def test_saml_xsw_candidate_and_build():
    xml = ('<Response><Signature><Reference URI="#a1"/></Signature>'
           '<Assertion ID="a1"><Subject>legit</Subject></Assertion></Response>')
    a = saml.analyze(xml)
    assert a["xsw_candidate"] is True
    xsw = saml.build_xsw(xml, "admin@victim.test")
    assert xsw.count("Assertion") > xml.count("Assertion")   # injected a second one


# ---- MFA / reset -----------------------------------------------------------

def test_reset_poisoning():
    link = "https://omnitrix-poc.example/reset?token=abc"
    assert mfa_reset.detect_reset_poisoning(link)["poisoned"] is True
    assert mfa_reset.detect_reset_poisoning("https://app.test/reset?token=abc")["poisoned"] is False


def test_token_and_otp_reuse():
    assert mfa_reset.token_reuse(200, 200)["reused"] is True
    assert mfa_reset.otp_reuse(200, 403)["reused"] is False


def test_otp_no_rate_limit():
    r = mfa_reset.otp_no_rate_limit([401] * 15)
    assert r["brute_forceable"] is True
    assert mfa_reset.otp_no_rate_limit([401, 401, 429])["brute_forceable"] is False


def test_account_enumeration_differential():
    exist = HTTPResponse(200, {}, "a user exists")
    absent = HTTPResponse(404, {}, "no")
    assert mfa_reset.account_enumeration(exist, absent)["enumerable"] is True


# ---- CVSS in report --------------------------------------------------------

def test_report_shows_cvss():
    e = Engagement(name="t", scope_in=["*.target.test"],
                   automated_tools_allowed=True, safe_harbor=True)
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    f = Finding(engagement_id=e.engagement_id, title="SQLi", vuln_class="sqli",
                severity=Severity.HIGH, target="https://app.target.test/x")
    req = HTTPRequest("GET", "https://app.target.test/x", {})
    resp = HTTPResponse(500, {}, "SQL syntax error")
    res = engine.capture_from_pair(req, resp, f.finding_id, e.engagement_id)
    f.evidence.extend(res.evidence)
    for ev in f.evidence:
        ev.review_status = ReviewStatus.REVIEWED_SUPPORTING
    for st in (FindingStatus.TRIAGED, FindingStatus.EVIDENCE_CAPTURED,
               FindingStatus.UNDER_REVIEW, FindingStatus.VALIDATED):
        lifecycle.transition(f, st)
    md = ReportBuilder([f], e).technical_report()
    assert "CVSS (suggested)" in md and "9.8" in md and "CVSS:3.1/AV:N" in md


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
