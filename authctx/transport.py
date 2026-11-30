"""AuthTransport — replay every probe with an account's session.

Wraps any Transport and merges an account's session headers into each request,
so an ordinary hunter becomes an AUTHENTICATED hunter without changing the
hunter. Build the evidence engine with it:

    engine = EvidenceEngine(root, transport=AuthTransport(account, DirectHTTPTransport()))

The account's session headers take precedence over the probe's own headers (so a
hunter can't accidentally drop the session). The caller's HTTPRequest is never
mutated — a copy carries the merged headers.
"""
from __future__ import annotations

from engines.evidence import HTTPRequest, HTTPResponse, Transport


class AuthTransport:
    def __init__(self, account, inner: Transport):
        self.account = account
        self.inner = inner

    def send(self, request: HTTPRequest) -> HTTPResponse:
        merged = dict(request.headers)
        merged.update(self.account.headers)        # session wins
        authed = HTTPRequest(method=request.method, url=request.url,
                             headers=merged, body=request.body,
                             http_version=request.http_version)
        return self.inner.send(authed)
