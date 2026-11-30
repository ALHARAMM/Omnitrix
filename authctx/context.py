"""Auth context — the captured sessions for one or two test accounts.

The operator logs in in their own browser (handling captcha / 2FA / OTP), then
the authenticated session (Cookie / Authorization / token headers) is handed to
Omnitrix — captured from a Burp request or pasted — and replayed. Two accounts
unlock cross-account IDOR/BOLA testing.

Session header VALUES are secrets: they are never logged, and `__repr__` masks
them. Keep them off-repo (don't commit a context dump).
"""
from __future__ import annotations

from dataclasses import dataclass, field

_SESSION_HEADERS = ("cookie", "authorization", "x-token", "x-auth-token",
                    "x-api-key", "x-csrf-token", "x-session")


@dataclass
class Account:
    name: str                              # e.g. "A" / "alice"
    headers: dict = field(default_factory=dict)   # session headers to replay

    def __repr__(self) -> str:
        keys = ",".join(self.headers)
        return f"Account(name={self.name!r}, headers=[{keys}] <masked>)"

    def is_populated(self) -> bool:
        return any(k.lower() in _SESSION_HEADERS for k in self.headers)


class AuthContext:
    def __init__(self):
        self._accounts: dict[str, Account] = {}

    def add(self, name: str, headers: dict) -> Account:
        acc = Account(name=name, headers=dict(headers))
        self._accounts[name] = acc
        return acc

    def add_from_burp(self, name: str, raw_request: str) -> Account:
        """Extract the session headers from a captured authenticated request."""
        from adapters.burp import parse_raw_request
        req = parse_raw_request(raw_request)
        headers = {k: v for k, v in req.headers.items()
                   if k.lower() in _SESSION_HEADERS}
        return self.add(name, headers)

    def get(self, name: str) -> Account | None:
        return self._accounts.get(name)

    def names(self) -> list[str]:
        return list(self._accounts)

    def validate(self, transport, probe_url: str) -> dict:
        """Confirm each account's session is live with one benign GET.

        Live = a 2xx that is not an obvious login/anonymous page. Returns
        {name: {"live": bool, "status": int}}.
        """
        from engines.evidence import HTTPRequest
        out = {}
        for name, acc in self._accounts.items():
            try:
                resp = transport.send(HTTPRequest("GET", probe_url, dict(acc.headers)))
                live = 200 <= resp.status_code < 300 and "login" not in (resp.body or "").lower()[:200]
                out[name] = {"live": live, "status": resp.status_code}
            except Exception as e:
                out[name] = {"live": False, "status": 0, "error": str(e)}
        return out
