"""Learning-loop tests — stale gate, precheck, outcomes, retro, prioritizer."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Finding, FindingStatus, Severity
from learning.model import Rule, RuleKind, RuleStatus, Confidence
from learning.store import RuleStore
from learning import outcome, retro, prioritize


def _store():
    return RuleStore(Path(tempfile.mkdtemp()) / "rules.json")


def test_store_roundtrip_atomic():
    s = _store()
    s.add(Rule(vuln_class="sqli", confidence=Confidence.HIGH, title="t"))
    s.save()
    s2 = RuleStore(s.path).load()
    assert len(s2.rules) == 1
    assert next(iter(s2.rules.values())).vuln_class == "sqli"


def test_auto_stale_on_failure_rate():
    s = _store()
    r = s.add(Rule(vuln_class="xss", confidence=Confidence.MEDIUM))
    for _ in range(3):
        s.record_application(r.rule_id, succeeded=False)
    assert s.get(r.rule_id).status == RuleStatus.STALE
    assert "Failed 3/3" in s.get(r.rule_id).reason


def test_retract_keeps_rule_disabled_not_deleted():
    s = _store()
    r = s.add(Rule(vuln_class="idor"))
    s.retract(r.rule_id, "triager said informative")
    assert s.get(r.rule_id) is not None                 # kept
    assert s.get(r.rule_id).status == RuleStatus.RETRACTED
    assert r not in s.active()


def test_precheck_confidence_floor_and_failrate():
    s = _store()
    low = s.add(Rule(vuln_class="cors", confidence=Confidence.LOW))
    assert s.precheck(low.rule_id, Confidence.MEDIUM)["usable"] is False
    hi = s.add(Rule(vuln_class="ssrf", confidence=Confidence.HIGH))
    assert s.precheck(hi.rule_id)["usable"] is True


def test_outcome_positive_creates_high_conf_discovery():
    s = _store()
    audit = Path(tempfile.mkdtemp()) / "submissions.json"
    r = outcome.ingest_outcome(s, "sqli", "validated", engagement_id="e1",
                               grounded=True, audit_path=audit)
    assert r.kind == RuleKind.DISCOVERY and r.confidence == Confidence.HIGH
    assert r.provenance == "triager-verdict"
    assert audit.exists()


def test_outcome_negative_creates_filter():
    s = _store()
    r = outcome.ingest_outcome(s, "clickjacking", "duplicate", grounded=True)
    assert r.kind == RuleKind.FILTER


def test_retro_proposes_then_apply_commits():
    e = Engagement(name="t")
    findings = [
        Finding(vuln_class="sqli", status=FindingStatus.VALIDATED),
        Finding(vuln_class="sqli", status=FindingStatus.VALIDATED),
        Finding(vuln_class="xss", status=FindingStatus.FALSE_POSITIVE),
        Finding(vuln_class="xss", status=FindingStatus.FALSE_POSITIVE),
    ]
    proposals = retro.analyze(findings, engagement_id=e.engagement_id)
    kinds = {(p["vuln_class"], p["kind"]) for p in proposals}
    assert ("sqli", "discovery") in kinds
    assert ("xss", "filter") in kinds
    s = _store()
    # accept only the sqli discovery proposal
    sqli_pid = next(p["proposal_id"] for p in proposals
                    if p["vuln_class"] == "sqli")
    committed = retro.apply(s, proposals, [sqli_pid])
    assert len(committed) == 1 and committed[0].vuln_class == "sqli"
    assert len(s.rules) == 1                             # only accepted one landed


def test_prioritizer_reorders_hunt_plan():
    s = _store()
    # learned: ssrf pays off (high discovery), cors is noise (high filter)
    s.add(Rule(kind=RuleKind.DISCOVERY, vuln_class="ssrf", confidence=Confidence.HIGH))
    s.add(Rule(kind=RuleKind.FILTER, vuln_class="cors", confidence=Confidence.HIGH))
    plan = {"autonomous": [
                {"slug": "cors", "url": "u1", "priority": 2},
                {"slug": "xss", "url": "u2", "priority": 3},
            ],
            "multistep": [{"slug": "ssrf", "url": "u3", "priority": 5}],
            "counts": {}}
    newp = prioritize.prioritize_plan(s, plan)
    # cors demoted below its base, ssrf boosted
    cors = next(j for j in newp["autonomous"] if j["slug"] == "cors")
    assert cors["priority"] < cors["base_priority"]
    ssrf = newp["multistep"][0]
    assert ssrf["priority"] > ssrf["base_priority"] and "learning" in ssrf
    # ranking helper
    ranked = prioritize.rank_classes(s, ["cors", "xss", "ssrf"])
    assert ranked[0][0] == "ssrf" and ranked[-1][0] == "cors"


def test_stale_rule_ignored_by_prioritizer():
    s = _store()
    r = s.add(Rule(kind=RuleKind.DISCOVERY, vuln_class="sqli", confidence=Confidence.HIGH))
    s.mark_stale(r.rule_id, "manually staled")
    delta, why = prioritize.class_adjustment(s, "sqli")
    assert delta == 0 and why == []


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
