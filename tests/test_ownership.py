"""Ownership verifier tests — offline (injected checks, no network)."""
import sys
import json
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from recon.ownership import OwnershipVerifier, Verdict, OwnershipVerdict
from recon.model import TakeoverCandidate, BucketCandidate


def _eng():
    return Engagement(name="acme", scope_in=["*.target.test"])


def _verifier(**kw):
    return OwnershipVerifier(engagement=_eng(),
                             cache_dir=Path(tempfile.mkdtemp()) / "oc", **kw)


def test_scope_override_owns_in_scope_subdomain():
    v = _verifier().verify("assets.target.test", program="acme")
    assert v.verdict == Verdict.OWNED
    assert any(c.name == "scope" and c.signal == "owned" for c in v.checks)


def test_unknown_when_all_checks_skip_or_fail():
    # out-of-scope host, no injected checks -> nothing proves ownership
    v = _verifier().verify("cdn.somewhere-else.com", program="acme")
    assert v.verdict == Verdict.UNKNOWN


def test_dns_check_positive():
    ver = _verifier(dns_resolve=lambda a: ["bucket.s3.target.test"])
    v = ver.verify("weird.somewhere-else.com", program="acme")
    assert v.verdict == Verdict.OWNED
    assert any(c.name == "dns" and c.signal == "owned" for c in v.checks)


def test_github_check_injected():
    ver = _verifier(gh_search=lambda asset, program: True)
    v = ver.verify("acme-prod-assets", program="acme")
    assert v.verdict == Verdict.OWNED
    assert any(c.name == "github" and c.signal == "owned" for c in v.checks)


def test_cache_roundtrip_and_reuse():
    ver = _verifier(gh_search=lambda a, p: True)
    v1 = ver.verify("acme-bucket", program="acme")
    # second call hits cache (flip gh_search to False -> would be UNKNOWN if re-run)
    ver.gh_search = lambda a, p: False
    v2 = ver.verify("acme-bucket", program="acme")
    assert v2.verdict == Verdict.OWNED == v1.verdict      # served from cache


def test_stale_cache_is_not_fresh_and_triggers_reverify():
    # out-of-scope asset whose ONLY proof was a (now-gone) github hit
    ver = _verifier(gh_search=lambda a, p: True)
    ver.verify("cdn.other.com", program="acme")
    p = ver._cache_path("acme", "cdn.other.com")
    d = json.loads(p.read_text())
    d["fetched_at"] = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
    p.write_text(json.dumps(d))
    cached = ver.load_cached("acme", "cdn.other.com")
    assert ver.is_fresh(cached) is False            # TTL expired
    # the proof has since disappeared -> re-verify -> no longer reportable
    ver.gh_search = lambda a, p: False
    ok, reason = ver.reportable("cdn.other.com", program="acme")
    assert ok is False and "not reportable" in reason


def test_reportable_gate():
    owned = _verifier(gh_search=lambda a, p: True)
    ok, reason = owned.reportable("acme-x", program="acme")
    assert ok is True and "owned via" in reason
    unknown = _verifier()
    ok2, reason2 = unknown.reportable("nope.other.com", program="acme")
    assert ok2 is False and "not reportable" in reason2


def test_tag_candidates():
    ver = _verifier()
    tk = TakeoverCandidate(subdomain="dead.target.test", cname="x.herokuapp.com", service="heroku")
    ver.tag_takeover(tk, program="acme")
    assert tk.ownership == "owned"            # in-scope subdomain override
    bk = BucketCandidate(name="random-unrelated-bucket", provider="s3", url="x")
    ver.tag_bucket(bk, program="acme")
    assert bk.ownership == "unknown"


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
