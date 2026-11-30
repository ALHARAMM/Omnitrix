"""End-to-end integration: ONE engine.run() must exercise core + extra hunters
across a multi-vuln app, write to the dual-graph, and the grey-box pass must
find BOLA. This proves the pieces work TOGETHER, not just in isolation.
"""
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from engines.evidence import HTTPResponse
from hunters.reflection import MARKER as XSS_MARKER
from authctx.context import AuthContext
from autonomy.engine import AutonomousEngine, Budget
from graph.model import NodeType


def _eng():
    return Engagement(name="acme", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


class MultiVulnApp:
    """One app with several planted, independent vulnerabilities."""
    def send(self, req):
        from urllib.parse import unquote
        url = unquote(req.url)          # decode payloads the hunters URL-encoded
        low = url.lower()
        h = {"Content-Type": "text/html"}

        # reflected XSS when the xss hunter's marker is echoed
        if f"<{XSS_MARKER}>" in url:
            return HTTPResponse(200, h, f"<html>echo <{XSS_MARKER}> back</html>")
        # NoSQL error on an operator param ([$ne])
        if "[$ne]" in url:
            return HTTPResponse(500, {}, "")
        # LFI on the traversal payload
        if "etc/passwd" in url:
            return HTTPResponse(200, {}, "root:x:0:0:root:/root:/bin/bash\n")
        # SQL error when a quote hits the id (path-sqli appends a quote)
        if "'" in url:
            return HTTPResponse(500, h, "You have an error in your SQL syntax near ''")
        # CRLF: reflect the injected header
        if "\r\n" in url and "x-0mn1tr1xinj" in low:
            return HTTPResponse(200, {"X-0mn1tr1xINJ": "1"}, "ok")
        # otherwise a plain framable HTML page (clickjacking/cache/cors classes)
        return HTTPResponse(200, h, "<html>home</html>")


def test_one_run_finds_multiple_classes_core_and_extra():
    e = _eng()
    engine = AutonomousEngine(e, transport=MultiVulnApp(),
                              evidence_root=str(Path(tempfile.mkdtemp())),
                              budget=Budget(max_rounds=12, max_intents=300))
    result = engine.run("Assess acme",
                        ["https://app.target.test/item?id=1&q=hello&file=a"])

    classes = {f.vuln_class for f in result.findings}
    # core hunters
    assert "xss" in classes
    # extended hunters wired into the SAME run
    assert "sqli-path" in classes
    assert "nosqli" in classes
    assert "lfi" in classes
    # the loop converged and recorded coverage + a populated dual-graph
    assert result.coverage["completeness"] == 1.0
    assert result.rounds < 12
    assert len(engine.exploration.by_type(NodeType.FINDING)) >= 4


def test_classify_api_vs_html():
    e = _eng()

    class Api:
        def send(self, req):
            return HTTPResponse(200, {"Content-Type": "application/json"}, '{"ok":true}')
    assert AutonomousEngine(e, transport=Api(),
                            evidence_root=str(Path(tempfile.mkdtemp()))
                            ).classify("https://app.target.test/api") == "api"
    assert AutonomousEngine(e, transport=MultiVulnApp(),
                            evidence_root=str(Path(tempfile.mkdtemp()))
                            ).classify("https://app.target.test/") == "html"


def test_greybox_bola_pass_integrated():
    e = _eng()
    MARKER = "SSN:999-00-1234"

    class BolaApp:
        def send(self, req):
            tok = req.headers.get("X-Token", "")
            if tok in ("tA", "tB") and req.url.endswith("/account/1"):
                return HTTPResponse(200, {}, f'{{"ssn":"{MARKER}"}}')   # broken object auth
            return HTTPResponse(401, {}, "no")
    ctx = AuthContext(); ctx.add("A", {"X-Token": "tA"}); ctx.add("B", {"X-Token": "tB"})
    engine = AutonomousEngine(e, transport=BolaApp(),
                              evidence_root=str(Path(tempfile.mkdtemp())),
                              auth_context=ctx)
    found = engine.run_greybox(["https://app.target.test/account/1"],
                               owner="A", other="B", owner_marker=MARKER)
    assert found and found[0].vuln_class == "idor"
    assert len(engine.exploration.by_type(NodeType.FINDING)) >= 1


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
