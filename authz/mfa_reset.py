"""MFA & password-reset deep analysis (Phase 6).

Pure analysis + probe builders for reset poisoning, token reuse/leakage, OTP
reuse, and account enumeration. Sending goes through the normal flow. Safety:
never brute-force real accounts or trigger unauthorized recovery — these confirm
a single controlled weakness.
"""
from __future__ import annotations

import re

EVIL_HOST = "omnitrix-poc.example"


# -- password reset poisoning (Host / X-Forwarded-Host) ---------------------

def reset_poisoning_headers(evil_host: str = EVIL_HOST) -> dict:
    return {"Host": evil_host, "X-Forwarded-Host": evil_host,
            "X-Forwarded-Server": evil_host}


def detect_reset_poisoning(reset_link_or_email: str, evil_host: str = EVIL_HOST) -> dict:
    """If the reset link the app generated points at our injected host, the token
    will be sent to us → account takeover."""
    poisoned = evil_host in (reset_link_or_email or "")
    return {"poisoned": poisoned,
            "detail": ("reset link points at the attacker host → token theft / ATO"
                       if poisoned else "reset link uses the canonical host (ok)")}


# -- reset token hygiene -----------------------------------------------------

def token_in_referer_risk(reset_page_html: str) -> dict:
    """A reset page that loads 3rd-party scripts leaks the token via Referer."""
    externals = re.findall(r'src=["\']https?://([^/"\']+)', reset_page_html or "")
    third_party = [h for h in externals if not h.endswith(".local")]
    return {"leak_risk": bool(third_party), "third_parties": sorted(set(third_party)),
            "detail": "token-bearing reset URL loads 3rd-party resources (Referer leak)"
                      if third_party else "no 3rd-party resource leak"}


def token_reuse(first_status: int, second_status: int) -> dict:
    """Same reset token accepted twice → token not invalidated on use."""
    reused = (200 <= first_status < 400) and (200 <= second_status < 400)
    return {"reused": reused,
            "detail": "reset token accepted more than once" if reused
                      else "reset token invalidated after use (ok)"}


# -- MFA / OTP ---------------------------------------------------------------

def otp_reuse(first_status: int, second_status: int) -> dict:
    reused = (200 <= first_status < 300) and (200 <= second_status < 300)
    return {"reused": reused,
            "detail": "same OTP accepted twice" if reused else "OTP single-use (ok)"}


def otp_no_rate_limit(attempt_statuses: list[int], lockout_codes=(429, 423)) -> dict:
    """Many OTP attempts without any lockout/429 → brute-forceable."""
    locked = any(s in lockout_codes for s in attempt_statuses)
    return {"brute_forceable": (len(attempt_statuses) >= 10 and not locked),
            "attempts": len(attempt_statuses), "lockout_seen": locked}


# -- account enumeration -----------------------------------------------------

def account_enumeration(resp_existing, resp_absent) -> dict:
    """A differential between an existing vs absent account (status/length/body)
    leaks which accounts exist."""
    diff_status = resp_existing.status_code != resp_absent.status_code
    la, lb = len(resp_existing.body or ""), len(resp_absent.body or "")
    diff_len = abs(la - lb) > max(10, int(0.1 * max(la, lb, 1)))
    enum = diff_status or diff_len
    return {"enumerable": enum,
            "detail": "response differs for existing vs absent account → user enumeration"
                      if enum else "uniform response (ok)"}
