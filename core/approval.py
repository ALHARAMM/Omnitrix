"""Approval gate + closed-question judge (ARTEX-inspired).

Every active action (a shell command, an HTTP request) passes a gate that
returns allow / ask / deny. Decisions come from, in order:

  1. operator rules  — match_type string | regex | argv (allow/deny/ask)
  2. code-owned denylist — programs whose prefix would run arbitrary code
     (bash, python, ssh, …) can never be auto-allowed; an allow is downgraded
     to ASK no matter what a rule says.
  3. closed-question judge — a fixed set of yes/no questions the CODE answers;
     any uncertainty resolves to ASK, never ALLOW (fail-closed), exactly like
     ARTEX's closed-question judge.

Every result records who decided (rule | judge | system) and a risk tier.
argv rules follow ARTEX semantics: a 1–8 token array matching a single simple
command's non-flag prefix exactly; pipes/lists/redirections/substitutions never
match.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from enum import Enum


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Decider(str, Enum):
    RULE = "rule"
    JUDGE = "judge"
    SYSTEM = "system"


class Risk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# Programs whose first argument can be arbitrary code — a prefix allow on these
# would let anything through, so they are never auto-allowed.
ARBITRARY_CODE = {
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php",
    "env", "xargs", "awk", "gawk", "nawk", "find", "eval", "exec",
    "ssh", "scp", "sudo", "su", "nc", "ncat", "socat", "docker", "kubectl",
}

_METACHAR = re.compile(r"[|&;<>`]|\$\(|\$\{|\n")
_ASSIGN = re.compile(r"^\w+=")


@dataclass
class ApprovalRule:
    match_type: str            # "string" | "regex" | "argv"
    pattern: object            # str, or list[str] for argv
    action: Decision = Decision.ASK


@dataclass
class ApprovalResult:
    decision: Decision
    decider: Decider
    risk: Risk
    reasons: list[str] = field(default_factory=list)
    matched_rule: object = None

    def __bool__(self) -> bool:            # truthy only when allowed
        return self.decision == Decision.ALLOW


def parse_simple_command(cmd: str) -> list[str] | None:
    """Return tokens iff `cmd` is ONE simple command (no shell operators,
    substitutions, assignments). Otherwise None (never argv-matchable)."""
    if not cmd or _METACHAR.search(cmd):
        return None
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return None
    if not tokens or _ASSIGN.match(tokens[0]):
        return None
    return tokens


def _positional(tokens: list[str]) -> list[str]:
    return [t for t in tokens if not t.startswith("-")]


def _program(tokens: list[str]) -> str:
    base = tokens[0].rsplit("/", 1)[-1] if tokens else ""
    return base.lower()


def argv_match(pattern: list[str], cmd: str) -> bool:
    if not isinstance(pattern, list) or not (1 <= len(pattern) <= 8):
        return False
    tokens = parse_simple_command(cmd)
    if tokens is None:
        return False
    pos = _positional(tokens)
    return len(pos) >= len(pattern) and pos[:len(pattern)] == pattern


class ApprovalGate:
    def __init__(self, rules: list[ApprovalRule] | None = None, engagement=None):
        self.rules = rules or []
        self.engagement = engagement

    # -- rule matching ----------------------------------------------------

    def _match_rule(self, text: str, cmd: str | None) -> ApprovalRule | None:
        for rule in self.rules:
            if rule.match_type == "string" and isinstance(rule.pattern, str):
                if rule.pattern in text:
                    return rule
            elif rule.match_type == "regex" and isinstance(rule.pattern, str):
                try:
                    if re.search(rule.pattern, text):
                        return rule
                except re.error:
                    continue
            elif rule.match_type == "argv" and cmd is not None:
                if argv_match(rule.pattern, cmd):
                    return rule
        return None

    # -- shell commands ---------------------------------------------------

    def evaluate_command(self, cmd: str) -> ApprovalResult:
        tokens = parse_simple_command(cmd)
        program = _program(tokens) if tokens else ""
        arbitrary = program in ARBITRARY_CODE or tokens is None  # compound → treat as arbitrary
        risk = Risk.HIGH if arbitrary else Risk.MEDIUM

        rule = self._match_rule(cmd, cmd)
        if rule is not None:
            if rule.action == Decision.DENY:
                return ApprovalResult(Decision.DENY, Decider.RULE, risk,
                                      ["matched deny rule"], rule)
            if rule.action == Decision.ALLOW:
                if arbitrary:
                    return ApprovalResult(Decision.ASK, Decider.SYSTEM, Risk.HIGH,
                                          [f"'{program or 'compound'}' can run arbitrary "
                                           f"code; allow downgraded to ask"], rule)
                return ApprovalResult(Decision.ALLOW, Decider.RULE, risk,
                                      ["matched allow rule"], rule)
            return ApprovalResult(Decision.ASK, Decider.RULE, risk, ["matched ask rule"], rule)

        # closed-question judge (fail-closed)
        if arbitrary:
            return ApprovalResult(Decision.ASK, Decider.JUDGE, Risk.HIGH,
                                  [f"no rule; '{program or 'compound command'}' can run "
                                   f"arbitrary code → ask"])
        return ApprovalResult(Decision.ASK, Decider.JUDGE, risk,
                              ["no rule for this command → ask (fail-closed)"])

    # -- HTTP actions -----------------------------------------------------

    def evaluate_http(self, method: str, url: str, vuln_class: str = "") -> ApprovalResult:
        from core.compliance import ALWAYS_OFF
        method = (method or "GET").upper()
        reasons = []

        in_scope = True
        if self.engagement is not None:
            from core.scope import in_scope as _in
            in_scope = _in(self.engagement, url)[0]

        # closed questions, in order; deny/ask short-circuit
        if not in_scope:
            return ApprovalResult(Decision.DENY, Decider.JUDGE, Risk.HIGH,
                                  [f"target out of scope"])
        if vuln_class in ALWAYS_OFF:
            return ApprovalResult(Decision.DENY, Decider.JUDGE, Risk.HIGH,
                                  [f"'{vuln_class}' is always-off"])

        rule = self._match_rule(f"{method} {url}", None)
        mutating = method not in ("GET", "HEAD", "OPTIONS")
        risk = Risk.MEDIUM if mutating else Risk.LOW
        if rule is not None:
            if rule.action == Decision.DENY:
                return ApprovalResult(Decision.DENY, Decider.RULE, risk, ["deny rule"], rule)
            if rule.action == Decision.ALLOW:
                return ApprovalResult(Decision.ALLOW, Decider.RULE, risk, ["allow rule"], rule)
            return ApprovalResult(Decision.ASK, Decider.RULE, risk, ["ask rule"], rule)

        if mutating:
            return ApprovalResult(Decision.ASK, Decider.JUDGE, Risk.MEDIUM,
                                  [f"{method} is state-changing → ask"])
        return ApprovalResult(Decision.ALLOW, Decider.JUDGE, Risk.LOW,
                              ["read-only, in-scope → allow"])
