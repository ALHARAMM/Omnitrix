"""Burp-MCP binding tests — fully offline (no Burp, no network)."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, FindingStatus, EvidenceType
from engines.evidence import EvidenceEngine, HTTPRequest
from adapters import burp
from surface.builder import SurfaceBuilder
from hunters.bindings import get_hunter


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


RAW_REQ = ("GET /api/orders?id=7 HTTP/1.1\r\n"
           "Host: app.target.test\r\n"
           "Cookie: session=supersecret\r\n"
           "User-Agent: x\r\n\r\n")
RAW_RESP = ("HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Set-Cookie: session=anothersecret; Path=/\r\n\r\n"
            '{"id":7,"owner":"someone-else"}')


def test_build_send_spec_unredacted_and_targeted():
    req = HTTPRequest("GET", "https://app.target.test/api/x?a=1",
                      {"Cookie": "session=live"})
    spec = burp.build_send_spec(req)
    assert spec["targetHostname"] == "app.target.test"
    assert spec["targetPort"] == 443 and spec["usesHttps"] is True
    assert "GET /api/x?a=1 HTTP/1.1" in spec["content"]
    assert "Host: app.target.test" in spec["content"]
    # sending must keep real creds (redaction is only for persisted evidence)
    assert "session=live" in spec["content"]


def test_parse_request_roundtrip():
    req = burp.parse_raw_request(RAW_REQ)
    assert req.method == "GET"
    assert req.url == "https://app.target.test/api/orders?id=7"
    assert req.headers["Cookie"] == "session=supersecret"


def test_parse_response():
    resp = burp.parse_raw_response(RAW_RESP)
    assert resp.status_code == 200 and resp.reason == "OK"
    assert resp.headers["Content-Type"] == "application/json"
    assert '"owner"' in resp.body


def test_capture_via_burp_seals_and_redacts():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    res = burp.capture_via_burp(engine, RAW_REQ, RAW_RESP,
                                finding_id="f1", engagement_id=e.engagement_id)
    assert res.success and len(res.evidence) == 2
    for ev in res.evidence:
        assert ev.sha256 and Path(ev.artifact_path).exists()
        assert ev.source == "burp-mcp"
    # credentials redacted in the persisted artifacts
    all_text = "".join(Path(ev.artifact_path).read_text() for ev in res.evidence)
    assert "supersecret" not in all_text and "anothersecret" not in all_text


def test_ingest_proxy_history():
    entries = [
        {"request": RAW_REQ},
        {"method": "POST", "url": "https://app.target.test/login", "content_type": "application/json"},
        {"request": RAW_REQ},   # dup -> collapsed
    ]
    eps = burp.ingest_proxy_history(entries)
    urls = {e.url for e in eps}
    assert "https://app.target.test/login" in urls
    assert any("/api/orders" in u for u in urls)
    # the two identical GETs collapse to one endpoint
    assert len([e for e in eps if "/api/orders" in e.url]) == 1


def test_oob_confirmed():
    token = "abc123.oob.example"
    assert burp.oob_confirmed([{"type": "dns", "raw": f"hit {token} from 1.2.3.4"}], token)
    assert burp.oob_confirmed([f"DNS lookup {token}"], token)
    assert not burp.oob_confirmed([{"type": "dns", "raw": "unrelated"}], token)
    assert not burp.oob_confirmed([], token)


def test_surface_add_burp_history():
    b = SurfaceBuilder(_eng())
    b.add_burp_history([{"request": RAW_REQ}])
    plan = b.hunt_plan()
    slugs = {d["slug"] for d in plan["autonomous"]} | {d["slug"] for d in plan["multistep"]}
    # id param -> idor/access-control/sqli candidates surfaced
    assert slugs & {"idor", "access-control", "sqli"}


def test_multistep_hunter_emits_via_burp_pair():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    ssrf = get_hunter("ssrf")(e, engine)       # multistep: autonomous hunt() refused
    finding = ssrf.from_burp_pair(
        RAW_REQ, RAW_RESP, "https://app.target.test/api/orders",
        signal={"hit": True, "title": "SSRF confirmed via OOB callback",
                "detail": "Collaborator DNS hit from target."})
    assert finding is not None
    assert finding.vuln_class == "ssrf"
    assert finding.status == FindingStatus.CANDIDATE
    assert len(finding.evidence) == 2
    assert all(ev.source == "burp-mcp" for ev in finding.evidence)
    assert "proof-ceiling" in finding.description


def test_burp_pair_respects_scope():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()))
    xss = get_hunter("xss")(e, engine)
    try:
        xss.from_burp_pair(RAW_REQ, RAW_RESP, "https://evil.example/x")
        assert False, "out-of-scope should raise"
    except PermissionError:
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
