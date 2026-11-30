"""Omnitrix CLI — thin entrypoint the .claude slash commands call.

Pure stdlib. Subcommands:
  surface   build the injection-point inventory + hunt plan -> JSON
  recon     passive recon (secrets/buckets/takeover/exposed) -> JSON
  rules     show rule-store health / prioritize a saved hunt plan

Run isolated:  python -I cli.py <subcommand> ...
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from schemas.engagement import Engagement
from surface.builder import SurfaceBuilder
from recon.orchestrator import ReconEngine
from learning.store import RuleStore
from learning import prioritize


def _engagement(args) -> Engagement:
    return Engagement(name=args.name, scope_in=args.scope or [],
                      scope_out=args.scope_out or [],
                      automated_tools_allowed=args.active,
                      safe_harbor=args.active)


def cmd_surface(args) -> int:
    e = _engagement(args)
    sb = SurfaceBuilder(e)
    for u in args.url or []:
        sb.add_url(u, source="manual")
    if args.html and args.base:
        sb.add_html(Path(args.html).read_text(encoding="utf-8", errors="replace"), args.base)
    if args.js and args.base:
        sb.add_js(Path(args.js).read_text(encoding="utf-8", errors="replace"), args.base)
    if args.openapi:
        sb.add_openapi(Path(args.openapi).read_text(encoding="utf-8", errors="replace"))
    plan = sb.hunt_plan()
    if args.rules:
        store = RuleStore(args.rules).load()
        plan = prioritize.prioritize_plan(store, plan)
    out = {"injection_points": [ip.to_dict() for ip in sb.build()], "hunt_plan": plan}
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(plan["counts"], indent=2))
    return 0


def cmd_recon(args) -> int:
    e = _engagement(args)
    r = ReconEngine(e)
    for t in args.text or []:
        r.add_text(Path(t).read_text(encoding="utf-8", errors="replace"), source=t)
    if args.files:
        r.add_files(args.files)
    r.add_urls(args.url or [])
    result = r.run(bucket_seeds=args.seed or [])
    if args.out:
        r.persist(args.out)
    print(json.dumps(result.summary(), indent=2))
    return 0


def cmd_rules(args) -> int:
    store = RuleStore(args.rules).load()
    print(json.dumps(store.health(), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="omnitrix")
    p.add_argument("--name", default="engagement")
    p.add_argument("--scope", action="append", help="in-scope host/glob (repeatable)")
    p.add_argument("--scope-out", action="append")
    p.add_argument("--active", action="store_true",
                   help="set automated_tools_allowed + safe_harbor (authorized)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("surface"); s.set_defaults(fn=cmd_surface)
    s.add_argument("--url", action="append")
    s.add_argument("--html"); s.add_argument("--js"); s.add_argument("--base")
    s.add_argument("--openapi"); s.add_argument("--rules"); s.add_argument("--out")

    rc = sub.add_parser("recon"); rc.set_defaults(fn=cmd_recon)
    rc.add_argument("--text", action="append"); rc.add_argument("--files", nargs="*")
    rc.add_argument("--url", action="append"); rc.add_argument("--seed", action="append")
    rc.add_argument("--out")

    ru = sub.add_parser("rules"); ru.set_defaults(fn=cmd_rules)
    ru.add_argument("--rules", required=True)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
