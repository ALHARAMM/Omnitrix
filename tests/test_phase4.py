"""Phase 4/6: race executor, smuggling builders, OAuth/session deep."""
import sys
import time
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engines.evidence import HTTPRequest, HTTPResponse
from autonomy.race import RaceExecutor
from adapters import smuggling
from authz import oauth_deep


# ---- Race executor ---------------------------------------------------------

class RaceyCoupon:
    """A coupon that SHOULD redeem once, but has no lock → over-redeems under
    concurrency (check-then-act with a gap)."""
    def __init__(self): self.remaining = 1
    def send(self, req):
        if self.remaining > 0:           # check
            time.sleep(0.02)             # window
            self.remaining -= 1          # act
            return HTTPResponse(200, {}, "redeemed")
        return HTTPResponse(409, {}, "already used")


class LockedCoupon:
    def __init__(self): self.remaining = 1; self.lock = threading.Lock()
    def send(self, req):
        with self.lock:
            if self.remaining > 0:
                time.sleep(0.02); self.remaining -= 1
                return HTTPResponse(200, {}, "redeemed")
            return HTTPResponse(409, {}, "already used")


def test_race_detects_over_redemption():
    ex = RaceExecutor(RaceyCoupon(), concurrency=8)
    r = ex.run(HTTPRequest("POST", "https://a.test/coupon", {}),
               expected_max=1, reproduce=False)
    assert r.anomaly is True and r.successes > 1


def test_race_locked_resource_no_anomaly():
    ex = RaceExecutor(LockedCoupon(), concurrency=8)
    r = ex.run(HTTPRequest("POST", "https://a.test/coupon", {}), expected_max=1)
    assert r.anomaly is False and r.successes == 1


# ---- Smuggling builders ----------------------------------------------------

def test_smuggling_variants_built():
    allv = smuggling.build_all("victim.test", "/")
    assert set(allv) == {"CL.TE", "TE.CL", "TE.TE", "CL.0"}
    clte = allv["CL.TE"]
    assert "Transfer-Encoding: chunked" in clte and "Content-Length:" in clte
    assert "\r\n" in clte and clte.startswith("POST / HTTP/1.1")


def test_smuggling_send_requires_approval():
    try:
        smuggling.send_raw("victim.test", 443, "raw", approved=False)
        assert False
    except PermissionError:
        pass


def test_smuggling_plan():
    assert any("timing" in s for s in smuggling.detection_plan())


# ---- OAuth / session deep --------------------------------------------------

def test_oauth_missing_state_and_pkce():
    url = "https://idp.test/authorize?client_id=x&response_type=code&redirect_uri=https://app"
    a = oauth_deep.analyze_authorize(url)
    kinds = {i["kind"] for i in a["issues"]}
    assert "missing-state" in kinds and "no-pkce" in kinds


def test_oauth_implicit_flow_flagged():
    url = "https://idp.test/authorize?client_id=x&response_type=token&state=s&code_challenge=c&redirect_uri=https://app"
    kinds = {i["kind"] for i in oauth_deep.analyze_authorize(url)["issues"]}
    assert "implicit-flow" in kinds


def test_oauth_redirect_uri_swap():
    url = "https://idp.test/authorize?client_id=x&redirect_uri=https://app/cb&state=s"
    swapped = oauth_deep.redirect_uri_swappable(url)
    assert "omnitrix-poc.example" in swapped


def test_session_fixation():
    pre = {"sessionid": "AAA"}; post_same = {"sessionid": "AAA"}; post_rot = {"sessionid": "BBB"}
    assert oauth_deep.session_fixation(pre, post_same)["fixation"] is True
    assert oauth_deep.session_fixation(pre, post_rot)["rotated"] is True


def test_privilege_change_without_rotation():
    before = {"sid": "X"}; after = {"sid": "X"}
    assert oauth_deep.privilege_change_without_rotation(before, after)["weak"] is True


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
