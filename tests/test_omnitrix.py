"""End-to-end scaffold tests — pure stdlib, run with: python -I -m pytest -q
or plain `python -I tests/test_omnitrix.py` (a tiny runner is at the bottom).

They exercise the merged guarantees:
  * scope + compliance gate blocks out-of-scope / disallowed classes
  * evidence engine seals SHA-256 + redacts credentials
  * lifecycle refuses illegal jumps to VALIDATED
  * readiness gate blocks reporting until evidence is complete
  * the CORS reference hunter emits a CANDIDATE with sealed evidence
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import (
    Engagement, Finding, FindingStatus, Severity, EvidenceType, ReviewStatus, Evidence,
)
from core import scope, lifecycle, review
from core.compliance import gate, proof_ceiling, ALWAYS_OFF
from engines.evidence import (
    EvidenceEngine, HTTPRequest, HTTPResponse, redact_headers, redact_text,
)
from hunters.registry import REGISTRY, new_classes
from hunters.cors_hunter import CORSHunter, EVIL_ORIGIN


def _eng(**kw):
    base = dict(name="t", scope_in=["*.target.test"], scope_out=["admin.target.test"],
                automated_tools_allowed=True, safe_harbor=True)
    base.update(kw)
    return Engagement(**base)


class FakeTransport:
    def __init__(self, response): self.response = response
    def send(self, request): return self.response


def test_scope_wildcard_and_out_wins():
    e = _eng()
    assert scope.in_scope(e, "https://app.target.test/x")[0] is True
    assert scope.in_scope(e, "https://admin.target.test")[0] is False   # out-of-scope wins
    assert scope.in_scope(e, "https://evil.test")[0] is False


def test_gate_blocks_when_flags_off():
    assert gate(_eng(automated_tools_allowed=False), "https://app.target.test", "xss").allowed is False
    assert gate(_eng(explicit_scanner_ban=True), "https://app.target.test", "xss").allowed is False
    assert gate(_eng(), "https://app.target.test", "xss").allowed is True


def test_gate_always_off():
    assert gate(_eng(), "https://app.target.test", "denial-of-service").allowed is False
    assert "denial-of-service" in ALWAYS_OFF


def test_registry_has_22_classes_incl_6_new():
    assert len(REGISTRY) >= 22
    assert set(new_classes()) == {
        "cache-poisoning", "clickjacking", "cors", "csrf",
        "prototype-pollution", "websocket",
    }


def test_redaction():
    hdrs, did = redact_headers({"Cookie": "a=b", "Accept": "*/*"})
    assert hdrs["Cookie"] == "[REDACTED]" and hdrs["Accept"] == "*/*" and did
    txt, did2 = redact_text("user=bob&password=hunter2&x=1")
    assert "hunter2" not in txt and did2


def test_evidence_engine_seals_sha256(tmpdir=None):
    import tempfile
    root = Path(tempfile.mkdtemp())
    e = _eng()
    f = Finding(engagement_id=e.engagement_id, vuln_class="cors", target="https://app.target.test")
    engine = EvidenceEngine(root)
    req = HTTPRequest("GET", "https://app.target.test", {"Cookie": "s=secret"})
    resp = HTTPResponse(200, {"Access-Control-Allow-Origin": EVIL_ORIGIN}, "ok")
    res = engine.capture_from_pair(req, resp, f.finding_id, e.engagement_id)
    assert res.success and len(res.evidence) == 2
    for ev in res.evidence:
        assert ev.sha256 and Path(ev.artifact_path).exists()
        assert Path(ev.metadata_path).exists()
    # credential was redacted in the persisted request artifact
    req_art = next(ev for ev in res.evidence if ev.evidence_type == EvidenceType.HTTP_REQUEST)
    assert "secret" not in Path(req_art.artifact_path).read_text()


def test_lifecycle_rejects_illegal_jump():
    f = Finding(status=FindingStatus.CANDIDATE)
    try:
        lifecycle.transition(f, FindingStatus.VALIDATED)
        assert False, "should have raised"
    except lifecycle.TransitionError:
        pass
    # legal path works
    lifecycle.transition(f, FindingStatus.TRIAGED)
    assert f.status == FindingStatus.TRIAGED


def test_readiness_blocks_without_evidence():
    f = Finding(status=FindingStatus.VALIDATED, severity=Severity.HIGH)   # no evidence
    r = review.engagement_readiness([f])
    assert r["ready"] is False and r["incomplete_evidence"] == [f.finding_id]


def test_cors_hunter_emits_candidate():
    import tempfile
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()),
                            transport=FakeTransport(HTTPResponse(
                                200,
                                {"Access-Control-Allow-Origin": EVIL_ORIGIN,
                                 "Access-Control-Allow-Credentials": "true"},
                                "secret-data")))
    hunter = CORSHunter(e, engine)
    finding = hunter.hunt("https://app.target.test/api/me")
    assert finding is not None
    assert finding.vuln_class == "cors"
    assert finding.status == FindingStatus.CANDIDATE     # NEVER auto-validated
    assert finding.severity == Severity.HIGH             # reflected + credentials
    assert len(finding.evidence) == 2
    assert "proof-ceiling" in finding.description


def test_proof_ceiling_defined_for_every_registry_class():
    for slug in REGISTRY:
        assert proof_ceiling(slug)   # non-empty for all


# -- plain-stdlib runner (no pytest needed) --------------------------------
if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn()
            passed += 1
            print(f"  PASS {fn.__name__}")
        except Exception:
            failed += 1
            print(f"  FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
