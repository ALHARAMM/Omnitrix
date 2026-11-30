"""UATransport — enforce a program-mandated User-Agent on every request.

Many bug-bounty programs require a specific marker in the User-Agent of every
request (e.g. YesWeHack's ' -BugBounty-<program>-31337 '). This wrapper appends
that suffix to the UA of every request before it leaves, so no hunter/probe/chain
can accidentally omit it. Compose it around any transport (or an AuthTransport):

    t = UATransport(" -BugBounty-grw-trading-fze-31337 ", DirectHTTPTransport())
    engine = EvidenceEngine(root, transport=t)

The caller's HTTPRequest is never mutated — a copy carries the adjusted UA.
"""
from __future__ import annotations

from engines.evidence import HTTPRequest, HTTPResponse, Transport

_DEFAULT_UA = "Mozilla/5.0 (Omnitrix bug-bounty)"


class UATransport:
    def __init__(self, suffix: str, inner: Transport, default_ua: str = _DEFAULT_UA):
        if not suffix:
            raise ValueError("UATransport requires a non-empty UA suffix")
        self.suffix = suffix
        self.inner = inner
        self.default_ua = default_ua

    def _ua_header_key(self, headers: dict) -> str | None:
        for k in headers:
            if k.lower() == "user-agent":
                return k
        return None

    def send(self, request: HTTPRequest) -> HTTPResponse:
        headers = dict(request.headers)
        key = self._ua_header_key(headers)
        base = headers[key] if key else self.default_ua
        if self.suffix.strip() not in base:
            base = base + self.suffix
        headers[key or "User-Agent"] = base
        tagged = HTTPRequest(method=request.method, url=request.url,
                             headers=headers, body=request.body,
                             http_version=request.http_version)
        return self.inner.send(tagged)
