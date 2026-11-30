"""Browser automation adapter (Phase 1) — Playwright integration seam.

Omnitrix is HTTP-only by default. This adapter is the single, well-defined seam
for browser-driven capabilities (JS execution, SPA crawling, DOM inspection,
network capture, real XSS verification). Playwright is an OPTIONAL dependency:
if it isn't installed the adapter reports unavailable and every method degrades
safely — nothing is faked.

To enable (in your pentest environment, not required for the test suite):
    pip install playwright && playwright install chromium

Then a concrete driver implements `BrowserDriver`. This module provides the
interface, availability check, and a verification contract so the rest of
Omnitrix can depend on it without importing Playwright.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


def playwright_available() -> bool:
    try:
        import importlib.util
        return importlib.util.find_spec("playwright") is not None
    except Exception:
        return False


@dataclass
class PageCapture:
    url: str
    status: int = 0
    dom: str = ""                       # outerHTML snapshot (optional)
    console_errors: list = field(default_factory=list)
    requests: list = field(default_factory=list)   # {method,url} seen
    discovered_urls: list = field(default_factory=list)


@dataclass
class XSSVerdict:
    executed: bool                      # did the controlled marker actually run?
    context: str = ""                   # html | attribute | js | url
    marker: str = ""
    evidence: str = ""


class BrowserDriver:
    """Interface a concrete Playwright driver implements. Methods raise
    BrowserUnavailable here so callers get a clear, non-faked failure."""

    def available(self) -> bool:
        return playwright_available()

    def crawl(self, url: str, max_pages: int = 20, auth_headers: dict | None = None) -> list[PageCapture]:
        raise BrowserUnavailable("crawl requires a Playwright driver")

    def verify_xss(self, url: str, marker: str) -> XSSVerdict:
        raise BrowserUnavailable("verify_xss requires a Playwright driver")

    def render(self, url: str, auth_headers: dict | None = None) -> PageCapture:
        raise BrowserUnavailable("render requires a Playwright driver")


class BrowserUnavailable(RuntimeError):
    pass


def get_driver() -> BrowserDriver:
    """Return a usable driver, or the base interface (available()==False) when
    Playwright isn't installed — so code can check and fall back to HTTP-only."""
    if playwright_available():
        try:
            from adapters.playwright_driver import PlaywrightDriver  # optional, user-provided
            return PlaywrightDriver()
        except Exception:
            pass
    return BrowserDriver()
