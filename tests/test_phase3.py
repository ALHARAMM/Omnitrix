"""Phase 1/5/7: DOM-XSS static analysis, browser interface, business logic, GraphQL-deep."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hunters import dom_xss, graphql_deep
from adapters import browser
from autonomy.business_logic import Workflow, WorkflowStep, analyze, questions_for_operator


# ---- DOM-XSS static analyzer ----------------------------------------------

def test_dom_direct_source_to_sink():
    js = "document.getElementById('o').innerHTML = location.hash;"
    flows = dom_xss.analyze_js(js)
    assert flows and flows[0].source == "location.hash" and flows[0].sink == "innerHTML"
    assert flows[0].confidence == "high"


def test_dom_tainted_variable_flow():
    js = "var q = location.search;\nel.innerHTML = q;"
    flows = dom_xss.analyze_js(js)
    assert any(f.source == "location.search" and f.sink == "innerHTML" for f in flows)


def test_dom_safe_code_no_flow():
    js = "el.textContent = location.search;"      # textContent is not a sink
    assert dom_xss.analyze_js(js) == []


def test_dom_postmessage_without_origin_check():
    js = "window.addEventListener('message', function(e){ div.innerHTML = e.data; });"
    flows = dom_xss.analyze_postmessage(js)
    assert flows and flows[0].source == "postMessage" and flows[0].confidence == "high"


def test_dom_postmessage_with_origin_check_lower_conf():
    js = ("window.addEventListener('message', function(e){ if(e.origin==='x')"
          " div.innerHTML = e.data; });")
    flows = dom_xss.analyze_postmessage(js)
    assert flows and flows[0].confidence == "medium"


# ---- Browser interface (guarded) -------------------------------------------

def test_browser_degrades_without_playwright():
    d = browser.get_driver()
    # in CI playwright isn't installed → base interface, available() False
    assert d.available() is False or browser.playwright_available()
    if not d.available():
        try:
            d.crawl("https://x.test/")
            assert False, "should raise when unavailable"
        except browser.BrowserUnavailable:
            pass


# ---- Business logic --------------------------------------------------------

def _checkout_wf():
    return Workflow("checkout", [
        WorkflowStep("add_to_cart", "POST", "/cart", ["product_id", "quantity"], True),
        WorkflowStep("apply_coupon", "POST", "/cart/coupon", ["coupon"], True),
        WorkflowStep("checkout", "POST", "/checkout",
                     ["amount", "user_id"], True, sensitive=True),
    ])


def test_business_logic_hypotheses():
    hyps = analyze(_checkout_wf())
    kinds = {h.kind for h in hyps}
    assert "qty-tamper" in kinds
    assert "coupon-reuse" in kinds
    assert "price-tamper" in kinds           # amount field
    assert "ownership-idor" in kinds         # user_id field
    assert "step-skip" in kinds              # sensitive checkout after coupon


def test_business_logic_asks_operator():
    qs = questions_for_operator(analyze(_checkout_wf()))
    assert qs and any("intended business rule" in q for q in qs)


# ---- GraphQL deep ----------------------------------------------------------

def test_graphql_builders():
    assert "a0:" in graphql_deep.alias_query("login", "(code:1)", 3)
    import json
    assert len(json.loads(graphql_deep.batch_query("{me}", 5))) == 5
    assert graphql_deep.depth_query(3).count("{") >= 3


def test_graphql_analysis():
    issues = graphql_deep.analyze(
        introspection_resp='{"data":{"__schema":{"types":[]}}}',
        batch_resp='[{"data":{}},{"data":{}}]',
        alias_resp='{"data":{"a0":1,"a1":2,"a2":3}}', alias_count=3,
        sensitive_field="adminSecret", field_resp='{"data":{"adminSecret":"x"}}')
    kinds = {i["kind"] for i in issues}
    assert {"introspection", "batching", "alias-abuse", "field-authz"} <= kinds


def test_graphql_clean_no_issues():
    assert graphql_deep.analyze(introspection_resp='{"errors":[{"message":"disabled"}]}') == []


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
