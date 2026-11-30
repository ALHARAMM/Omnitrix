"""API discovery + JSON-body injection + autopwn integration — offline."""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, Severity
from engines.evidence import EvidenceEngine, HTTPResponse
from recon.api_discovery import discover
from hunters.extra_bindings import get_extra, ALL_EXTRA
from autonomy.engine import AutonomousEngine


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


# ---- API discovery (the /api/v2 lesson) -----------------------------------

class NeptuneLike:
    """v1 uses X-Token, a hidden v2 uses X-Session."""
    def send(self, req):
        p = urlparse(req.url).path
        if p in ("/api/v1/", "/api/v2/"):
            return HTTPResponse(200, {}, "[]")
        if p == "/api/v1/user":
            return HTTPResponse(400, {}, '{"error":"X-Token header authentication missing"}')
        if p == "/api/v2/user":
            return HTTPResponse(400, {}, '{"error":"X-Session header authentication missing"}')
        if p == "/api/v1/config":
            return HTTPResponse(200, {}, '{"server":"x"}')
        return HTTPResponse(404, {}, "nf")


def test_api_discovery_finds_hidden_version_and_auth_headers():
    amap = discover(NeptuneLike(), "https://app.target.test/")
    assert "v1" in amap.versions and "v2" in amap.versions
    assert any("X-Token" in a for a in amap.auth_headers)
    assert any("X-Session" in a for a in amap.auth_headers)
    urls = {e["url"] for e in amap.endpoints}
    assert any(u.endswith("/api/v2/user") for u in urls)     # the shadow endpoint


# ---- JSON-body hunters -----------------------------------------------------

def _json_hunter(slug, resp):
    class T:
        def send(self, req):
            self.req = req
            return resp
    e = EvidenceEngine(Path(tempfile.mkdtemp()), transport=T())
    return get_extra(slug)(_eng(), e)


def test_json_sqli():
    h = _json_hunter("json-sqli", HTTPResponse(500, {}, "You have an error in your SQL syntax"))
    f = h.hunt("https://app.target.test/api/v1/login")
    assert f is not None and f.vuln_class == "json-sqli"


def test_json_nosqli():
    h = _json_hunter("json-nosqli", HTTPResponse(500, {}, ""))
    f = h.hunt("https://app.target.test/api/v1/login")
    assert f is not None and f.vuln_class == "json-nosqli"


def test_json_ssti():
    h = _json_hunter("json-ssti", HTTPResponse(200, {}, '{"msg":"51317"}'))
    f = h.hunt("https://app.target.test/api/v1/render")
    assert f is not None and f.severity == Severity.HIGH


def test_json_mass_assign():
    h = _json_hunter("json-mass-assign", HTTPResponse(201, {}, '{"name":"x","role":"admin"}'))
    f = h.hunt("https://app.target.test/api/v1/user")
    assert f is not None and f.vuln_class == "json-mass-assign"


def test_json_hunters_bound():
    assert {"json-sqli", "json-nosqli", "json-ssti", "json-mass-assign"} <= set(ALL_EXTRA)


def test_json_probe_is_application_json():
    h = _json_hunter("json-sqli", HTTPResponse(200, {}, "ok"))
    h.hunt("https://app.target.test/api/v1/login")
    assert h.engine.transport.req.headers.get("Content-Type") == "application/json"


# ---- autopwn: classify + discover in one call ------------------------------

def test_autopwn_classifies_api_and_discovers():
    e = _eng()
    engine = AutonomousEngine(e, transport=NeptuneLike(),
                              evidence_root=str(Path(tempfile.mkdtemp())))
    result, api_map, greybox = engine.autopwn("Assess", ["https://app.target.test/api/v1/"])
    assert api_map is not None
    assert "v2" in api_map.versions                          # found the hidden version
    assert any("classified=api" in n for n in result.notes)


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
