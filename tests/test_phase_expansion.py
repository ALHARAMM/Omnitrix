"""Phase 3/10/11 expansion: payload engine, throttle transport, CVSS."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engines.evidence import HTTPRequest, HTTPResponse
from reporting import cvss
from adapters.throttle_transport import ThrottleTransport, RateConfig, BudgetExceeded
from hunters.payloads import (
    PayloadEngine, detect_context, payloads_for, mutate, MARKER,
)


# ---- CVSS 3.1 --------------------------------------------------------------

def test_cvss_critical_rce():
    r = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert r["score"] == 9.8 and r["severity"] == "Critical"


def test_cvss_medium_info_leak():
    r = cvss.base_score("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    assert r["score"] == 5.3 and r["severity"] == "Medium"


def test_cvss_scope_changed_xss():
    r = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert r["severity"] in ("Medium",) and 6.0 <= r["score"] <= 6.5


def test_cvss_missing_metric_rejected():
    try:
        cvss.base_score("CVSS:3.1/AV:N/AC:L")
        assert False
    except ValueError:
        pass


def test_cvss_suggest_for_class():
    s = cvss.suggest_for_class("sqli")
    assert s and s["score"] == 9.8


# ---- Throttle transport ----------------------------------------------------

class FakeClock:
    def __init__(self): self.t = 0.0
    def now(self): return self.t
    def sleep(self, s): self.t += max(0.0, s)


class _Inner:
    def __init__(self, resp=None): self.resp = resp or HTTPResponse(200, {}, "ok"); self.n = 0
    def send(self, req): self.n += 1; return self.resp


def test_throttle_paces_requests():
    c = FakeClock()
    t = ThrottleTransport(_Inner(), RateConfig(rps=2.0, jitter=0.0),
                          clock=c.now, sleep=c.sleep)
    for _ in range(3):
        t.send(HTTPRequest("GET", "https://a.target.test/", {}))
    # 3 requests at 2 rps => at least 1.0s of pacing elapsed
    assert c.now() >= 1.0


def test_throttle_total_budget():
    c = FakeClock()
    t = ThrottleTransport(_Inner(), RateConfig(rps=100, max_total=2),
                          clock=c.now, sleep=c.sleep)
    t.send(HTTPRequest("GET", "https://a.target.test/", {}))
    t.send(HTTPRequest("GET", "https://a.target.test/", {}))
    try:
        t.send(HTTPRequest("GET", "https://a.target.test/", {}))
        assert False
    except BudgetExceeded:
        pass


def test_throttle_backoff_on_429_retry_after():
    c = FakeClock()
    inner = _Inner(HTTPResponse(429, {"Retry-After": "5"}, ""))
    t = ThrottleTransport(inner, RateConfig(rps=100, backoff_base=1),
                          clock=c.now, sleep=c.sleep)
    t.send(HTTPRequest("GET", "https://a.target.test/", {}))
    assert c.now() >= 5.0            # honored Retry-After


def test_throttle_per_host_budget():
    c = FakeClock()
    t = ThrottleTransport(_Inner(), RateConfig(rps=100, max_per_host=1),
                          clock=c.now, sleep=c.sleep)
    t.send(HTTPRequest("GET", "https://a.target.test/", {}))
    try:
        t.send(HTTPRequest("GET", "https://a.target.test/x", {}))
        assert False
    except BudgetExceeded:
        pass


# ---- Payload engine --------------------------------------------------------

def test_context_detection():
    assert "attribute" in detect_context(f'<input value="{MARKER}">')
    assert "js" in detect_context(f"<script>var x='{MARKER}'</script>")
    assert detect_context("no marker here") == []


def test_context_aware_selection():
    eng = PayloadEngine()
    attr = eng.select("xss", f'<input value="{MARKER}">')
    assert any('"' in p for p in attr)                 # attribute-breakout payloads
    html_ctx = payloads_for("xss", "html")
    assert any("onerror" in p or "onload" in p for p in html_ctx)


def test_payloads_for_classes():
    assert payloads_for("sqli") and "'" in payloads_for("sqli")
    assert any("7331*7" in p for p in payloads_for("ssti"))
    assert any("etc/passwd" in p for p in payloads_for("lfi"))


def test_mutation_variants():
    m = mutate("<script>")
    assert m["url"] == "%3Cscript%3E" and m["double_url"].startswith("%25")
    assert m["base64"] and m["html_entity"] == "&lt;script&gt;"


def test_effectiveness_tracking_feeds_best():
    eng = PayloadEngine()
    eng.record("sqli", "'", True); eng.record("sqli", "'", True)
    eng.record("sqli", "\"", False)
    assert eng.best("sqli", 1) == ["'"]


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
