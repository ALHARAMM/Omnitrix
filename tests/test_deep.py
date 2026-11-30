"""Unified DeepAnalyzer (Phase 12) + Playwright driver seam."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from autonomy.deep import DeepAnalyzer
from autonomy.business_logic import Workflow, WorkflowStep


def test_deep_unifies_sources_with_cvss():
    d = DeepAnalyzer()
    d.from_js("el.innerHTML = location.hash;", "https://app.test/a.js")
    d.from_graphql("https://app.test/graphql",
                   introspection_resp='{"data":{"__schema":{}}}',
                   sensitive_field="adminSecret",
                   field_resp='{"data":{"adminSecret":"x"}}')
    d.from_oauth("https://idp.test/authorize?client_id=x&response_type=code&redirect_uri=https://a")
    d.from_saml('<Response><Assertion/></Response>')
    d.from_websocket("wss://app.test/ws", 101, auth_via_cookie=True)
    d.from_workflow(Workflow("checkout", [
        WorkflowStep("pay", "POST", "/pay", ["amount", "user_id"], True, sensitive=True)]))

    cands = d.candidates()
    sources = {c.source for c in cands}
    assert {"dom-xss", "graphql-deep", "oauth-deep", "saml", "ws-deep",
            "business-logic"} <= sources
    # every candidate with a known class got a CVSS suggestion
    xss = next(c for c in cands if c.source == "dom-xss")
    assert xss.cvss and "CVSS:3.1" in xss.cvss["vector"]
    # sorted most-severe first
    sevs = [c.severity for c in cands]
    assert sevs == sorted(sevs, key=lambda s: {"critical":0,"high":1,"medium":2,"low":3}.get(s,4))


def test_deep_dedup_and_summary():
    d = DeepAnalyzer()
    d.from_js("x.innerHTML = location.hash;", "u")
    d.from_js("x.innerHTML = location.hash;", "u")   # same -> deduped
    s = d.summary()
    assert s["total"] >= 1 and "dom-xss" in s["by_source"]


# ---- Playwright seam -------------------------------------------------------

def test_playwright_driver_imports_without_browser():
    # importing the module must never fail even without playwright installed
    import importlib
    mod = importlib.import_module("adapters.playwright_driver")
    drv = mod.PlaywrightDriver()
    # available() reflects whether playwright is installed; methods raise cleanly if not
    if not drv.available():
        from adapters.browser import BrowserUnavailable
        try:
            drv.render("https://x.test/")
            assert False
        except BrowserUnavailable:
            pass


def test_get_driver_returns_usable_interface():
    from adapters.browser import get_driver, BrowserDriver
    d = get_driver()
    assert isinstance(d, BrowserDriver)       # concrete if playwright present, base otherwise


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
