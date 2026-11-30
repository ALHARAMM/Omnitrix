"""Phase 2/4/8/9: OOB correlation, blind SQLi, scanner parsers, OpenAPI wiring."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse
from adapters.oob import OOBManager, Interaction
from adapters import scanners
from hunters.blind_sqli import BlindSQLiEngine
from autonomy.engine import AutonomousEngine


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


# ---- OOB correlation -------------------------------------------------------

class FakeProvider:
    def __init__(self): self.q = []
    def domain(self): return "oob.example"
    def poll(self): out = self.q; self.q = []; return out


def test_oob_token_and_payload():
    p = FakeProvider()
    m = OOBManager(p, "e1")
    tok = m.new_token("ssrf-avatar")
    assert m.payload_host(tok).endswith(".oob.example")
    assert m.payload_url(tok).startswith("http://")


def test_oob_correlates_and_confirms():
    p = FakeProvider()
    m = OOBManager(p, "e1")
    tok = m.new_token("ssrf")
    p.q.append({"token": tok, "protocol": "dns", "remote-address": "1.2.3.4"})
    p.q.append({"token": "unrelated-xyz", "protocol": "http"})   # must be ignored
    new = m.poll()
    assert len(new) == 1 and new[0].token == tok
    assert m.confirmed(tok) is True
    assert m.confirmed("nope") is False


def test_oob_dedup_and_expiry():
    p = FakeProvider()
    clk = [100.0]
    m = OOBManager(p, "e1", clock=lambda: clk[0])
    tok = m.new_token("x")
    hit = {"token": tok, "protocol": "dns", "remote-address": "9.9.9.9"}
    p.q += [hit, hit]
    assert len(m.poll()) == 1                     # deduped
    tok2 = m.new_token("y")
    clk[0] = 500.0
    assert m.expired(tok2, max_age=60) is True    # no interaction, aged out


# ---- Blind SQLi (boolean + time) -------------------------------------------

class BooleanVulnDB:
    """TRUE condition returns the 'real' page; FALSE returns a short/empty one."""
    def send(self, req):
        u = req.url
        if "1'%20AND%20'1'%3D'1" in u or "1' AND '1'='1" in u.replace("%20", " ").replace("%27", "'").replace("%3D", "="):
            return HTTPResponse(200, {}, "A" * 500)   # matches baseline
        if "'1'='2" in u.replace("%27", "'").replace("%3D", "=").replace("%20", " "):
            return HTTPResponse(200, {}, "A" * 20)     # diverges
        return HTTPResponse(200, {}, "A" * 500)        # baseline


def test_blind_sqli_boolean():
    e = _eng()
    eng = BlindSQLiEngine(e, BooleanVulnDB())
    r = eng.test("https://app.target.test/item?id=1", "id")
    assert r.confirmed and r.technique == "boolean"


class TimeVulnDB:
    """SLEEP payload delays via the injected clock."""
    def __init__(self, clk): self.clk = clk
    def send(self, req):
        if "SLEEP(5)" in req.url.replace("%20", " ").replace("%28", "(").replace("%29", ")"):
            self.clk[0] += 5.0
        return HTTPResponse(200, {}, "ok")


def test_blind_sqli_time():
    e = _eng()
    clk = [0.0]
    db = TimeVulnDB(clk)
    eng = BlindSQLiEngine(e, db, clock=lambda: clk[0], repeats=2)
    r = eng.test("https://app.target.test/item?id=1", "id")
    assert r.confirmed and r.technique == "time"


def test_blind_sqli_clean_no_hit():
    e = _eng()
    class Clean:
        def send(self, req): return HTTPResponse(200, {}, "same")
    r = BlindSQLiEngine(e, Clean()).test("https://app.target.test/i?id=1", "id")
    assert r.confirmed is False


def test_blind_sqli_out_of_scope():
    e = _eng()
    class X:
        def send(self, req): return HTTPResponse(200, {}, "x")
    try:
        BlindSQLiEngine(e, X()).test("https://evil.example/i?id=1", "id")
        assert False
    except PermissionError:
        pass


# ---- Scanner parsers -------------------------------------------------------

def test_parse_nuclei():
    jsonl = '{"template-id":"exposed-env","info":{"name":"ENV exposure","severity":"high"},"matched-at":"https://x/.env"}'
    out = scanners.parse_nuclei_jsonl(jsonl)
    assert out and out[0]["source"] == "nuclei" and out[0]["severity"] == "high"
    assert out[0]["confirmed"] is False          # scanner result is a candidate


def test_parse_dalfox():
    data = '[{"type":"V","severity":"high","data":"https://x?q=1","param":"q","evidence":"<script>"}]'
    out = scanners.parse_dalfox_json(data)
    assert out and out[0]["source"] == "dalfox"


def test_scanner_guarded_when_absent():
    f, note = scanners.run_nuclei("https://app.target.test/")
    assert isinstance(f, list)                    # never raises


# ---- OpenAPI wiring --------------------------------------------------------

def test_seed_openapi_adds_endpoints():
    spec = {"servers": [{"url": "https://app.target.test"}],
            "paths": {"/users/{id}": {"get": {"parameters": [{"name": "id"}]}},
                      "/merge": {"post": {"requestBody": {"content": {"application/json": {}}}}}}}
    eng = AutonomousEngine(_eng(), evidence_root=str(Path(tempfile.mkdtemp())))
    n = eng.seed_openapi(spec)
    assert n == 2
    urls = {ep.url for ep in eng.surface._endpoints.values()}
    assert any("/users/{id}" in u for u in urls)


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
