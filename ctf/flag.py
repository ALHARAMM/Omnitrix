"""Flag extraction for common CTF / lab platforms."""
from __future__ import annotations

import re

FLAG_PATTERNS: dict[str, re.Pattern] = {
    # Hacker101:  ^FLAG^<hex>$FLAG$
    "hacker101": re.compile(r"\^FLAG\^[0-9a-fA-F]{16,}\$FLAG\$"),
    # Generic brace flags: flag{...}, FLAG{...}, HTB{...}, CTF{...}, picoCTF{...}
    "brace": re.compile(r"(?:[A-Za-z0-9_]{1,12})?\{[ -z]{3,160}\}"),
    # PortSwigger Web Security Academy solve banner
    "portswigger": re.compile(r"(?i)Congratulations,? you(?:'ve| have)? solved the lab"),
}

# Which patterns to try by default (order matters: specific before generic).
_DEFAULT_ORDER = ("hacker101", "portswigger", "brace")


def extract_flags(text: str, platform: str | None = None) -> list[str]:
    """Return distinct flag strings found in text.

    `platform` restricts to one pattern; otherwise a safe default set is used.
    The generic 'brace' pattern is only applied when platform is explicitly
    'brace' or None-with-brace, to avoid matching unrelated `{...}` noise... but
    we keep it in the default set because lab pages rarely contain stray braces.
    """
    names = (platform,) if platform else _DEFAULT_ORDER
    found: list[str] = []
    seen: set[str] = set()
    for name in names:
        rx = FLAG_PATTERNS.get(name)
        if rx is None:
            continue
        for m in rx.finditer(text or ""):
            val = m.group(0)
            if val not in seen:
                seen.add(val)
                found.append(val)
    return found
