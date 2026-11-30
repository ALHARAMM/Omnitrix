"""UATransport tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engines.evidence import HTTPRequest, HTTPResponse
from adapters.ua_transport import UATransport

SUFFIX = " -BugBounty-grw-trading-fze-31337 "


class Capture:
    def send(self, req):
        self.req = req
        return HTTPResponse(200, {}, "ok")


def test_appends_suffix_when_ua_present():
    cap = Capture()
    t = UATransport(SUFFIX, cap)
    t.send(HTTPRequest("GET", "https://x.dropxl.com/", {"User-Agent": "curl/8"}))
    assert cap.req.headers["User-Agent"] == "curl/8" + SUFFIX


def test_sets_default_ua_when_absent():
    cap = Capture()
    t = UATransport(SUFFIX, cap)
    t.send(HTTPRequest("GET", "https://x.dropxl.com/", {}))
    ua = cap.req.headers["User-Agent"]
    assert SUFFIX.strip() in ua and ua.startswith("Mozilla/5.0")


def test_idempotent_no_double_suffix():
    cap = Capture()
    t = UATransport(SUFFIX, cap)
    already = "curl/8" + SUFFIX
    t.send(HTTPRequest("GET", "https://x.dropxl.com/", {"User-Agent": already}))
    assert cap.req.headers["User-Agent"].count("31337") == 1


def test_case_insensitive_header_key():
    cap = Capture()
    t = UATransport(SUFFIX, cap)
    t.send(HTTPRequest("GET", "https://x.dropxl.com/", {"user-agent": "x"}))
    assert SUFFIX.strip() in cap.req.headers["user-agent"]


def test_empty_suffix_rejected():
    try:
        UATransport("", Capture())
        assert False
    except ValueError:
        pass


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
