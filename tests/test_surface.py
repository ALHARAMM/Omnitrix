"""L1 surface-layer tests — fully offline (local fixtures, no network/tools)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from surface import extract, classify
from surface.model import Endpoint
from surface.builder import SurfaceBuilder
from surface import sources


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


def test_classify_param_maps_to_classes():
    assert "redirect" in classify.classify_param("next")
    assert "ssrf" in classify.classify_param("url")
    assert set(classify.classify_param("user_id")) & {"idor", "access-control", "sqli"}
    assert "xss" in classify.classify_param("q")
    # unknown-ish param yields nothing or only valid slugs
    for s in classify.classify_param("zzz_unknown"):
        assert s  # all valid registry slugs by construction


def test_classify_endpoint_html_and_json():
    c = classify.classify_endpoint("https://a.target.test/", "GET", "text/html", html=True)
    assert "clickjacking" in c and "cache-poisoning" in c
    j = classify.classify_endpoint("https://a.target.test/api/m", "POST", "application/json")
    assert "prototype-pollution" in j and "csrf" in j
    g = classify.classify_endpoint("https://a.target.test/graphql", "POST")
    assert "graphql" in g


def test_extract_url_params():
    ep = extract.extract_from_url("https://a.target.test/s?q=1&next=/x")
    assert set(ep.params) == {"q", "next"}


def test_extract_forms():
    html = ('<html><form action="/login" method="post">'
            '<input name="user"><input name="password" type="password">'
            '<input type="file" name="avatar"></form></html>')
    forms = extract.extract_forms(html, "https://a.target.test/page")
    assert len(forms) == 1
    f = forms[0]
    assert f.method == "POST" and f.url.endswith("/login")
    assert set(f.params) == {"user", "password", "avatar"}
    assert f.content_type == "multipart/form-data"   # file input upgrades enctype


def test_extract_js_endpoints():
    js = 'fetch("/api/v1/orders?id=5"); const u="https://a.target.test/me";'
    eps = extract.extract_urls_from_js(js, "https://a.target.test/app.js")
    urls = {e.url for e in eps}
    assert any("/api/v1/orders" in u for u in urls)
    assert any(u.endswith("/me") for u in urls)


def test_extract_openapi():
    spec = {
        "servers": [{"url": "https://a.target.test"}],
        "paths": {
            "/users/{id}": {"get": {"parameters": [{"name": "id"}]}},
            "/merge": {"post": {"requestBody": {"content": {"application/json": {}}}}},
        },
    }
    eps = extract.extract_from_openapi(spec)
    by = {(e.method, e.url.split("//")[-1]): e for e in eps}
    assert any(m == "GET" and "/users/{id}" in u for (m, u) in by)
    merge = next(e for e in eps if e.url.endswith("/merge"))
    assert merge.method == "POST" and merge.content_type == "application/json"


def test_builder_produces_scoped_injection_points():
    b = SurfaceBuilder(_eng())
    b.add_url("https://app.target.test/s?q=1&next=/x", source="archive")
    b.add_url("https://OUT.evil.example/s?q=1", source="archive")   # out of scope
    b.add_html('<form action="/login" method="post"><input name="user"></form>',
               "https://app.target.test/login")
    points = b.build()
    urls = {ip.url for ip in points}
    assert not any("evil.example" in u for u in urls)              # scope enforced
    # the ?next= param should suggest redirect/ssrf
    nexts = [ip for ip in points if ip.param == "next"]
    assert nexts and set(nexts[0].suspected_classes) & {"redirect", "ssrf"}


def test_hunt_plan_splits_autonomous_and_multistep():
    b = SurfaceBuilder(_eng())
    b.add_url("https://app.target.test/s?q=hi&url=http://x", source="archive")
    plan = b.hunt_plan()
    a_slugs = {d["slug"] for d in plan["autonomous"]}
    m_slugs = {d["slug"] for d in plan["multistep"]}
    assert "xss" in a_slugs                     # q -> xss, autonomous
    assert "ssrf" in m_slugs                    # url -> ssrf, multistep
    assert plan["counts"]["autonomous"] >= 1
    # no slug appears in both buckets
    assert not (a_slugs & m_slugs)


def test_sources_guarded_when_tools_absent():
    # These must never raise, even with no binaries / no network.
    eps, note = sources.from_gau("target.test")
    assert isinstance(eps, list)
    eps2, note2 = sources.from_katana("https://app.target.test")
    assert isinstance(eps2, list)
    # (wayback cdx is network; not called here)


def test_persist_writes_inventory(tmp=None):
    import tempfile, json
    b = SurfaceBuilder(_eng())
    b.add_url("https://app.target.test/s?q=1", source="archive")
    out = Path(tempfile.mkdtemp()) / "surface.json"
    b.persist(out)
    data = json.loads(out.read_text())
    assert "injection_points" in data and "hunt_plan" in data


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
