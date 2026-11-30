"""Passive recon tier tests — fully offline (no tools, no network)."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schemas.engagement import Engagement
from recon import secrets, buckets, takeover, endpoints
from recon.orchestrator import ReconEngine
from surface.builder import SurfaceBuilder


def _eng():
    return Engagement(name="t", scope_in=["*.target.test"],
                      automated_tools_allowed=True, safe_harbor=True)


# A deliberately fake AWS key (not real) for detection testing.
FAKE_AWS = "AKIA" + "Q" * 16
BLOB = (f"const k = '{FAKE_AWS}';\n"
        "db = 'postgres://admin:S3cretP@ss@db.internal:5432/app'\n"
        "ghp_" + "a" * 36 + "\n"
        "nothing to see here\n")


def test_secret_detection_redacts_and_fingerprints():
    found = secrets.detect_secrets(BLOB, source="app.js")
    kinds = {s.kind for s in found}
    assert "aws_access_key" in kinds
    assert "db_uri_with_password" in kinds
    assert "github_pat" in kinds
    for s in found:
        # the FULL secret must never appear in the stored record
        assert FAKE_AWS not in s.preview
        assert "S3cretP@ss" not in s.preview
        assert s.fingerprint and len(s.fingerprint) == 16
    aws = next(s for s in found if s.kind == "aws_access_key")
    assert aws.preview.startswith("AKIA") and "****" in aws.preview
    assert aws.severity == "critical"


def test_secret_dedup():
    txt = FAKE_AWS + "\n" + FAKE_AWS + "\n"
    assert len(secrets.detect_secrets(txt)) == 1


def test_scan_files(tmp=None):
    d = Path(tempfile.mkdtemp())
    (d / "config.py").write_text(f"KEY='{FAKE_AWS}'", encoding="utf-8")
    found = secrets.scan_files([d / "config.py"])
    assert any(s.kind == "aws_access_key" for s in found)


def test_bucket_candidate_generation():
    cands = buckets.generate_bucket_candidates(["https://app.target.test/"])
    names = {c.name for c in cands}
    provs = {c.provider for c in cands}
    assert provs == {"s3", "gcs", "azure"}
    assert any(n.startswith("target") for n in names)
    assert any(c.url.endswith(".s3.amazonaws.com/") for c in cands)
    assert all(c.ownership == "unknown" for c in cands)   # candidates only


def test_takeover_fingerprints():
    assert takeover.match_takeover("x.target.test", "foo.github.io") is not None
    assert takeover.match_takeover("y.target.test", "bar.herokuapp.com").service == "heroku"
    assert takeover.match_takeover("z.target.test", "real.target.test") is None
    cands = takeover.scan_takeovers([("a.target.test", "a.s3.amazonaws.com"),
                                     ("b.target.test", "b.internal.corp")])
    assert len(cands) == 1 and cands[0].service == "aws-s3"


def test_exposed_endpoint_classifier():
    urls = ["https://app.target.test/.env",
            "https://app.target.test/.git/HEAD",
            "https://app.target.test/swagger-ui/",
            "https://app.target.test/home"]
    ex = endpoints.scan_exposed(urls)
    cats = {e.category for e in ex}
    assert {"dotenv", "git", "swagger"} <= cats
    assert not any(e.url.endswith("/home") for e in ex)
    assert next(e for e in ex if e.category == "dotenv").severity == "critical"


def test_recon_engine_scope_and_dedup():
    eng = _eng()
    r = ReconEngine(eng)
    r.add_text(BLOB, "repo")
    r.add_urls(["https://app.target.test/.env",
                "https://OUT.evil.example/.env"])          # out of scope
    r.add_resolved("dead.target.test", "gone.herokuapp.com")
    r.add_resolved("out.evil.example", "x.github.io")       # out of scope
    result = r.run(bucket_seeds=["target.test"])
    # exposed: only the in-scope .env
    assert len(result.exposed) == 1 and "target.test" in result.exposed[0].url
    # takeover: only the in-scope heroku
    assert len(result.takeovers) == 1 and result.takeovers[0].service == "heroku"
    assert result.secrets and result.buckets
    assert result.summary()["secrets"] >= 3


def test_recon_from_surface_corpus():
    eng = _eng()
    sb = SurfaceBuilder(eng)
    sb.add_url("https://app.target.test/.git/config")
    r = ReconEngine(eng)
    r.add_surface(sb)
    result = r.run()
    assert any(e.category == "git" for e in result.exposed)


def test_persist(tmp=None):
    import json
    r = ReconEngine(_eng())
    r.add_text(BLOB, "repo")
    out = Path(tempfile.mkdtemp()) / "recon.json"
    r.run(bucket_seeds=["target.test"])
    r.persist(out)
    data = json.loads(out.read_text())
    assert "summary" in data and "secrets" in data
    # persisted secrets never contain a full raw key
    assert FAKE_AWS not in out.read_text()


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
