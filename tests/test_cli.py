"""CLI smoke tests — drive cli.main() in-process (stdlib, offline)."""
import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cli
from learning.store import RuleStore
from learning.model import Rule, RuleKind, Confidence


def _run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(argv)
    return rc, buf.getvalue()


def test_cli_surface_writes_plan():
    out = Path(tempfile.mkdtemp()) / "surface.json"
    rc, printed = _run(["--scope", "*.target.test", "--active", "surface",
                        "--url", "https://app.target.test/s?q=1&url=http://x",
                        "--out", str(out)])
    assert rc == 0
    counts = json.loads(printed)
    assert "autonomous" in counts and "multistep" in counts
    data = json.loads(out.read_text())
    assert data["hunt_plan"]["counts"]["autonomous"] >= 1


def test_cli_surface_with_rules_reorders():
    rules = Path(tempfile.mkdtemp()) / "rules.json"
    store = RuleStore(rules)
    store.add(Rule(kind=RuleKind.DISCOVERY, vuln_class="ssrf", confidence=Confidence.HIGH))
    store.save()
    out = Path(tempfile.mkdtemp()) / "surface.json"
    rc, _ = _run(["--scope", "*.target.test", "--active", "surface",
                  "--url", "https://app.target.test/s?url=http://x",
                  "--rules", str(rules), "--out", str(out)])
    assert rc == 0
    data = json.loads(out.read_text())
    ssrf_jobs = [j for j in data["hunt_plan"]["multistep"] if j["slug"] == "ssrf"]
    assert ssrf_jobs and ssrf_jobs[0].get("learning_delta", 0) > 0


def test_cli_recon_summary():
    out = Path(tempfile.mkdtemp()) / "recon.json"
    txtfile = Path(tempfile.mkdtemp()) / "dump.txt"
    txtfile.write_text("key=AKIA" + "Q" * 16, encoding="utf-8")
    rc, printed = _run(["--scope", "*.target.test", "recon",
                        "--text", str(txtfile), "--seed", "target.test",
                        "--out", str(out)])
    assert rc == 0
    summary = json.loads(printed)
    assert summary["secrets"] >= 1 and summary["buckets"] >= 1


def test_cli_rules_health():
    rules = Path(tempfile.mkdtemp()) / "rules.json"
    RuleStore(rules).load()  # no file yet
    store = RuleStore(rules)
    store.add(Rule(vuln_class="xss", confidence=Confidence.HIGH))
    store.save()
    rc, printed = _run(["rules", "--rules", str(rules)])
    assert rc == 0
    assert json.loads(printed)["total"] == 1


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
