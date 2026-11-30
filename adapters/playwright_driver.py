"""Concrete Playwright browser driver (optional dependency).

Implements adapters.browser.BrowserDriver using Playwright. Imported only by
`adapters.browser.get_driver()` when Playwright is installed, so the core stays
dependency-free. Playwright is imported lazily inside methods, so merely importing
this module never fails.

Enable:  pip install playwright && playwright install chromium

Not exercised by the offline test suite (no browser); this is the integration
seam for the pentest environment. XSS verification uses a controlled marker and
an `onerror`/`alert` hook — never destructive script.
"""
from __future__ import annotations

from adapters.browser import BrowserDriver, PageCapture, XSSVerdict, BrowserUnavailable


class PlaywrightDriver(BrowserDriver):
    def __init__(self, headless: bool = True, timeout_ms: int = 15000):
        self.headless = headless
        self.timeout_ms = timeout_ms

    def available(self) -> bool:
        from adapters.browser import playwright_available
        return playwright_available()

    def _pw(self):
        try:
            from playwright.sync_api import sync_playwright
            return sync_playwright
        except Exception as e:
            raise BrowserUnavailable(f"playwright not usable: {e}")

    def render(self, url: str, auth_headers: dict | None = None) -> PageCapture:
        sync_playwright = self._pw()
        cap = PageCapture(url=url)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=self.headless)
            ctx = browser.new_context(extra_http_headers=auth_headers or {})
            page = ctx.new_page()
            page.on("console", lambda m: cap.console_errors.append(m.text) if m.type == "error" else None)
            page.on("request", lambda r: cap.requests.append({"method": r.method, "url": r.url}))
            resp = page.goto(url, timeout=self.timeout_ms)
            cap.status = resp.status if resp else 0
            cap.dom = page.content()
            cap.discovered_urls = page.eval_on_selector_all(
                "a[href]", "els => els.map(e => e.href)") or []
            browser.close()
        return cap

    def crawl(self, url: str, max_pages: int = 20, auth_headers: dict | None = None):
        seen, queue, out = set(), [url], []
        while queue and len(out) < max_pages:
            u = queue.pop(0)
            if u in seen:
                continue
            seen.add(u)
            try:
                cap = self.render(u, auth_headers)
            except Exception:
                continue
            out.append(cap)
            for link in cap.discovered_urls:
                if link.startswith(url.split("/", 3)[0] + "//" + url.split("/")[2]):
                    queue.append(link)
        return out

    def verify_xss(self, url: str, marker: str) -> XSSVerdict:
        sync_playwright = self._pw()
        fired = {"v": False, "ctx": ""}
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=self.headless)
            page = browser.new_context().new_page()
            page.on("dialog", lambda d: (fired.__setitem__("v", marker in (d.message or "")),
                                         d.dismiss()))
            try:
                page.goto(url, timeout=self.timeout_ms)
                page.wait_for_timeout(800)
            except Exception:
                pass
            browser.close()
        return XSSVerdict(executed=fired["v"], marker=marker,
                          evidence="alert() fired with controlled marker" if fired["v"] else "")
