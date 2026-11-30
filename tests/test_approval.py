"""Approval gate + closed-question judge tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from core.approval import (
    ApprovalGate, ApprovalRule, Decision, Decider, Risk, argv_match, parse_simple_command,
)


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"])


def test_argv_match_semantics():
    assert argv_match(["git", "push"], "git push --force") is True
    assert argv_match(["git", "push"], "git -C /repo push") is False   # flag value shifts prefix
    assert argv_match(["git", "push"], "git push | tee x") is False    # compound
    assert argv_match(["git", "push"], "git push && rm -rf /") is False
    assert argv_match(["ls"], "ls -la /tmp") is True


def test_parse_rejects_compound():
    assert parse_simple_command("echo hi") == ["echo", "hi"]
    assert parse_simple_command("echo hi | cat") is None
    assert parse_simple_command("FOO=1 echo hi") is None
    assert parse_simple_command("echo $(whoami)") is None


def test_denylist_downgrades_allow_to_ask():
    g = ApprovalGate([ApprovalRule("argv", ["bash"], Decision.ALLOW)])
    r = g.evaluate_command("bash -c 'id'")
    assert r.decision == Decision.ASK and r.decider == Decider.SYSTEM
    assert r.risk == Risk.HIGH


def test_allow_rule_for_safe_command():
    g = ApprovalGate([ApprovalRule("argv", ["ls"], Decision.ALLOW)])
    r = g.evaluate_command("ls -la")
    assert r.decision == Decision.ALLOW and r.decider == Decider.RULE


def test_deny_rule_wins():
    g = ApprovalGate([ApprovalRule("string", "rm -rf", Decision.DENY)])
    assert g.evaluate_command("rm -rf /tmp/x").decision == Decision.DENY


def test_judge_fail_closed_no_rule():
    g = ApprovalGate([])
    # unknown command → ask, never allow
    assert g.evaluate_command("nmap -sV target").decision == Decision.ASK
    assert g.evaluate_command("python3 x.py").decision == Decision.ASK   # arbitrary code


def test_http_readonly_in_scope_allowed():
    g = ApprovalGate(engagement=_eng())
    r = g.evaluate_http("GET", "https://app.target.test/x")
    assert r.decision == Decision.ALLOW and r.risk == Risk.LOW


def test_http_mutating_asks():
    g = ApprovalGate(engagement=_eng())
    assert g.evaluate_http("POST", "https://app.target.test/x").decision == Decision.ASK


def test_http_out_of_scope_denied():
    g = ApprovalGate(engagement=_eng())
    assert g.evaluate_http("GET", "https://evil.example/").decision == Decision.DENY


def test_http_always_off_denied():
    g = ApprovalGate(engagement=_eng())
    assert g.evaluate_http("GET", "https://app.target.test/", "denial-of-service").decision == Decision.DENY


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
