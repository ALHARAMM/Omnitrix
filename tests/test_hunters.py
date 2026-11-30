"""Coverage tests for the full 22-class hunter swarm.

Each autonomous hunter gets a crafted vulnerable response and must emit a
CANDIDATE with sealed evidence. Each multi-step hunter must refuse autonomous
hunt() and expose an operator plan(). Pure stdlib.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement, FindingStatus
from engines.evidence import EvidenceEngine, HTTPResponse
from hunters.registry import REGISTRY
from hunters.bindings import BINDINGS, get_hunter, unbound_slugs


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


class FakeTransport:
    def __init__(self, response): self.response = response
    def send(self, request): return self.response


# slug -> (target, crafted vulnerable response)
_LONG = "x" * 300
CASES = {
    "cors": ("https://app.target.test/api/me",
             HTTPResponse(200, {"Access-Control-Allow-Origin": "https://omnitrix-poc.example",
                                "Access-Control-Allow-Credentials": "true"}, "data")),
    "xss": ("https://app.target.test/s",
            HTTPResponse(200, {"Content-Type": "text/html"}, "hello <0mn1tr1xPoC> world")),
    "redirect": ("https://app.target.test/go",
                 HTTPResponse(302, {"Location": "https://omnitrix-poc.example/benign"}, "")),
    "ssti": ("https://app.target.test/p",
             HTTPResponse(200, {"Content-Type": "text/html"}, "result is 51317 done")),
    "sqli": ("https://app.target.test/i?id=1",
             HTTPResponse(500, {}, "You have an error in your SQL syntax near ''")),
    "xxe": ("https://app.target.test/xml",
            HTTPResponse(200, {"Content-Type": "application/xml"}, "<omnitrix>ping</omnitrix>")),
    "clickjacking": ("https://app.target.test/",
                     HTTPResponse(200, {"Content-Type": "text/html"}, "<html>app</html>")),
    "csrf": ("https://app.target.test/",
             HTTPResponse(200, {"Set-Cookie": "sessionid=abc123; Path=/"}, "ok")),
    "cache-poisoning": ("https://app.target.test/",
                        HTTPResponse(200, {"Content-Type": "text/html"},
                                     "<link href=//0mn1tr1xCP.omnitrix-poc.example/a.css>")),
    "graphql": ("https://app.target.test/graphql",
                HTTPResponse(200, {"Content-Type": "application/json"},
                             '{"data":{"__schema":{"types":[{"name":"Query"}]}}}')),
    "oauth": ("https://app.target.test/authorize?client_id=1",
              HTTPResponse(302, {"Location": "https://omnitrix-poc.example/cb?code=x"}, "")),
    "jwt": ("https://app.target.test/",
            HTTPResponse(200, {}, 'token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.')),
    "prototype-pollution": ("https://app.target.test/merge",
                            HTTPResponse(200, {"Content-Type": "application/json"},
                                         '{"ok":true,"leak":"0mn1tr1xAPI"}')),
    "access-control": ("https://app.target.test/api/me", HTTPResponse(200, {}, _LONG)),
    "idor": ("https://app.target.test/api/orders/1", HTTPResponse(200, {}, _LONG)),
    "upload": ("https://app.target.test/upload",
               HTTPResponse(201, {}, '{"stored":"/files/omnitrix.php.jpg"}')),
    "deser": ("https://app.target.test/",
              HTTPResponse(200, {"Set-Cookie": "state=rO0ABXNyABd...; Path=/"}, "ok")),
    "websocket": ("https://app.target.test/",
                  HTTPResponse(101, {"Upgrade": "websocket"}, "")),
}

MULTISTEP = {"smuggling", "race", "rce", "ssrf"}


def test_every_registry_slug_is_bound():
    assert unbound_slugs() == [], f"unbound: {unbound_slugs()}"
    assert set(BINDINGS) == set(REGISTRY)


def test_autonomous_hunters_emit_candidate():
    failures = []
    for slug, (target, resp) in CASES.items():
        e = _eng()
        engine = EvidenceEngine(Path(tempfile.mkdtemp()), transport=FakeTransport(resp))
        hunter = get_hunter(slug)(e, engine)
        finding = hunter.hunt(target)
        if finding is None:
            failures.append(f"{slug}: no finding emitted")
            continue
        if finding.status != FindingStatus.CANDIDATE:
            failures.append(f"{slug}: status {finding.status} != CANDIDATE")
        if len(finding.evidence) != 2:
            failures.append(f"{slug}: {len(finding.evidence)} evidence (want 2)")
        if not all(ev.sha256 for ev in finding.evidence):
            failures.append(f"{slug}: evidence missing SHA-256")
    assert not failures, "\n".join(failures)


def test_all_autonomous_classes_covered():
    # Every bound non-multistep slug must have a test case.
    autonomous = set(BINDINGS) - MULTISTEP
    assert autonomous <= set(CASES), f"untested: {autonomous - set(CASES)}"


def test_multistep_hunters_refuse_and_plan():
    for slug in MULTISTEP:
        e = _eng()
        engine = EvidenceEngine(Path(tempfile.mkdtemp()))
        hunter = get_hunter(slug)(e, engine)
        assert hunter.requires_multistep is True
        try:
            hunter.hunt("https://app.target.test/")
            assert False, f"{slug} should refuse autonomous hunt"
        except NotImplementedError:
            pass
        plan = hunter.plan("https://app.target.test/")
        assert isinstance(plan, list) and len(plan) >= 2


def test_out_of_scope_blocked_for_all():
    e = _eng()
    engine = EvidenceEngine(Path(tempfile.mkdtemp()),
                            transport=FakeTransport(HTTPResponse(200, {}, "x")))
    hunter = get_hunter("xss")(e, engine)
    try:
        hunter.hunt("https://evil.example/")
        assert False, "out-of-scope should be blocked"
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
