#!/usr/bin/env python3
"""Omnitrix status line for Claude Code.

Renders a green, branded status bar (left ⌚ OMNITRIX mark + model, dir, git
branch) on the bottom line of the Claude Code CLI. Wired via .claude/settings.json;
activates automatically when Claude Code runs inside the Omnitrix directory.
Reads the session JSON on stdin, prints one ANSI line.
"""
import sys
import os
import json
import subprocess

# --- ANSI (true green theme) ------------------------------------------------
R = "\033[0m"
B = "\033[1m"
DIM = "\033[2m"
GBRIGHT = "\033[38;5;46m"   # bright green (Omnitrix core glow)
GREEN = "\033[38;5;34m"    # green
GDARK = "\033[38;5;28m"    # deep green
BLACK = "\033[48;5;16m"    # black faceplate
BGG = "\033[48;5;22m"      # dark-green background

# The Omnitrix dial: a green hourglass on a black faceplate (Ben 10).
# ⧗ (U+29D7 black hourglass) is a text glyph, so it takes our green ANSI color
# instead of rendering as a multicolor emoji.
DIAL = "⧗"            # ⧗  — fallback-safe hourglass


def _get():
    try:
        return json.load(sys.stdin)
    except Exception:
        return {}


def main():
    d = _get()
    model = (d.get("model") or {}).get("display_name") or "Claude"
    ws = d.get("workspace") or {}
    cwd = ws.get("current_dir") or d.get("cwd") or os.getcwd()
    base = os.path.basename(cwd.rstrip("/")) or cwd

    branch = ""
    try:
        branch = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=1).stdout.strip()
    except Exception:
        pass

    # lines of context the session may pass
    sep = f" {DIM}│{R} "
    # clean green OMNITRIX badge (no glyph)
    brand = f"{BGG}{B}{GBRIGHT} OMNITRIX {R}"
    parts = [
        brand,
        f"{GREEN}▸{R} {B}{base}{R}",
        f"{GDARK}{model}{R}",
    ]
    if branch:
        parts.append(f"{GREEN}⎇ {branch}{R}")
    parts.append(f"{GDARK}{DIM}autonomous web/api pentest{R}")
    line = sep.join(parts)
    # write UTF-8 bytes directly so glyphs render regardless of console locale
    try:
        sys.stdout.buffer.write(line.encode("utf-8"))
    except Exception:
        sys.stdout.write(line)


if __name__ == "__main__":
    main()
