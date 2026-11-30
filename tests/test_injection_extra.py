"""Extended injection hunters + unicode auth + SSRF chain — offline."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Severity, FindingStatus
from engines.evidence import EvidenceEngine, HTTPResponse
from hunters.extra_bindings import get_extra, ALL_EXTRA
from authz.unicode_auth import collisions, normalizes_to, UnicodeAuthTester
from autonomy import ssrf_chain


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


def _hunter(slug, resp):
    class T:
        def send(self, req):
            self.last = req
            return resp
    e = EvidenceEngine(Path(tempfile.mkdtemp()), transport=T())
    return get_extra(slug)(_eng(), e)


# ---- injection hunters -----------------------------------------------------

def test_nosqli_detects_error():
    h = _hunter("nosqli", HTTPResponse(500, {}, ""))
    f = h.hunt("https://app.target.test/u?id=1")
    assert f is not None and f.vuln_class == "nosqli"


def test_lfi_detects_passwd():
    h = _hunter("lfi", HTTPResponse(200, {}, "root:x:0:0:root:/root:/bin/bash\n"))
    f = h.hunt("https://app.target.test/file?f=a")
    assert f is not None and f.severity == Severity.CRITICAL


def test_ldap_detects_error():
    h = _hunter("ldap", HTTPResponse(200, {}, "javax.naming.NamingException: bad filter"))
    assert h.hunt("https://app.target.test/s?u=a") is not None


def test_crlf_detects_injected_header():
    h = _hunter("crlf", HTTPResponse(200, {"X-0mn1tr1xINJ": "1"}, "ok"))
    f = h.hunt("https://app.target.test/r?x=1")
    assert f is not None and f.vuln_class == "crlf"


def test_host_header_reflection():
    from hunters.injection_extra import HostHeaderHunter
    evil = HostHeaderHunter.EVIL_HOST
    h = _hunter("host-header", HTTPResponse(200, {}, f'<a href="https://{evil}/reset">x</a>'))
    assert h.hunt("https://app.target.test/") is not None


def test_mass_assignment_detects_privileged_field():
    h = _hunter("mass-assign", HTTPResponse(201, {}, '{"name":"x","role":"admin"}'))
    f = h.hunt("https://app.target.test/api/user")
    assert f is not None and f.severity == Severity.HIGH


def test_secure_responses_no_hit():
    assert _hunter("nosqli", HTTPResponse(200, {}, "ok")).hunt("https://app.target.test/u?id=1") is None
    assert _hunter("lfi", HTTPResponse(200, {}, "not found")).hunt("https://app.target.test/f?f=a") is None


def test_all_extra_bound():
    assert set(ALL_EXTRA) >= {"nosqli", "lfi", "ldap", "crlf", "host-header", "mass-assign"}


# ---- unicode auth ----------------------------------------------------------

def test_unicode_collisions():
    cols = collisions("admin")
    assert any(normalizes_to(c, "admin") for c in cols)      # a fullwidth NFKC-collision
    assert any("​" in c for c in cols)                  # a zero-width variant


def test_unicode_auth_tester_flags_accepted_collision():
    class RegApp:
        def send(self, req):
            return HTTPResponse(201, {}, '{"created":true}')   # accepts any username
    t = UnicodeAuthTester(_eng(), RegApp(), register_path="api/v1/user")
    issues = t.test("https://app.target.test/", "admin")
    assert issues and any(i["normalizes_to_target"] for i in issues)


# ---- ssrf chain ------------------------------------------------------------

def test_ssrf_chain_finds_flag_on_internal_service():
    FLAG = "^FLAG^" + "e" * 64 + "$FLAG$"

    def fetch(url):
        # the mystery service on :8080 returns a flag at /flag only
        if url == "http://127.0.0.1:8080/flag":
            return FLAG
        return ""
    res = ssrf_chain.enumerate_internal(fetch, flag_platform="hacker101")
    assert FLAG in res.flags


def test_ssrf_cloud_probe_marks_metadata():
    def fetch(url):
        if "169.254.170.2" in url:
            return '{"AccessKeyId":"ASIA...","Token":"x"}'
        return ""
    res = ssrf_chain.probe_cloud_metadata(fetch)
    assert res.cloud and any("proof ceiling" in n for n in res.notes)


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
