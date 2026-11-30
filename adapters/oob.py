"""Out-of-band (OOB) subsystem — Phase 2.

Confirms blind vulnerabilities via callback correlation. The CORE (unique
per-test tokens, interaction store, finding↔interaction mapping, dedup, timeout)
is pure stdlib and verified by tests. The actual listener is an external
provider (Interactsh / Burp Collaborator / self-hosted) injected via the
`OOBProvider` protocol — so no public-server dependency is baked in.

An OOB interaction is NOT automatically proof of the originally-suspected class:
`OOBManager` only maps the hit back to the exact test that embedded the token;
the hunter/operator still assesses whether that proves the specific vuln.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class Interaction:
    token: str                 # the correlation id matched
    protocol: str = "dns"      # dns | http | https | smtp
    source: str = ""           # observed source ip/host
    at: float = field(default_factory=time.time)
    raw: str = ""


class OOBProvider(Protocol):
    def domain(self) -> str: ...
    def poll(self) -> list: ...       # returns raw interaction dicts/strings


@dataclass
class _Test:
    token: str
    label: str
    created: float
    interactions: list = field(default_factory=list)


class OOBManager:
    def __init__(self, provider: OOBProvider, engagement_id: str = "",
                 clock=time.time):
        self.provider = provider
        self.engagement_id = engagement_id
        self._clock = clock
        self._tests: dict[str, _Test] = {}
        self._seen: set[str] = set()      # dedup key per interaction

    # -- per-test tokens ---------------------------------------------------

    def new_token(self, label: str = "") -> str:
        """Unique correlation id for one test (also usable as a subdomain)."""
        token = "o" + uuid.uuid4().hex[:18]
        self._tests[token] = _Test(token=token, label=label, created=self._clock())
        return token

    def payload_host(self, token: str) -> str:
        return f"{token}.{self.provider.domain()}"

    def payload_url(self, token: str, scheme: str = "http") -> str:
        return f"{scheme}://{self.payload_host(token)}/"

    # -- polling + correlation --------------------------------------------

    def poll(self) -> list[Interaction]:
        """Pull interactions from the provider, correlate to the test that
        embedded the token, dedupe, and return the newly-correlated ones."""
        new: list[Interaction] = []
        for raw in (self.provider.poll() or []):
            it = self._normalize(raw)
            if it is None:
                continue
            key = f"{it.token}|{it.protocol}|{it.source}|{it.raw[:60]}"
            if key in self._seen:
                continue
            # match the token to a known test (token is a substring of the host)
            matched = next((tok for tok in self._tests if tok in it.token or it.token in tok
                            or tok in (it.raw or "")), None)
            if matched is None:
                continue                      # unrelated interaction → ignore
            it.token = matched
            self._seen.add(key)
            self._tests[matched].interactions.append(it)
            new.append(it)
        return new

    def _normalize(self, raw) -> Interaction | None:
        if isinstance(raw, Interaction):
            return raw
        if isinstance(raw, dict):
            tok = raw.get("token") or raw.get("full-id") or raw.get("unique-id") or ""
            return Interaction(token=str(tok), protocol=raw.get("protocol", "dns"),
                               source=raw.get("remote-address", raw.get("source", "")),
                               raw=str(raw))
        if isinstance(raw, str):
            return Interaction(token=raw, raw=raw)
        return None

    # -- verdicts ----------------------------------------------------------

    def confirmed(self, token: str) -> bool:
        t = self._tests.get(token)
        return bool(t and t.interactions)

    def interactions_for(self, token: str) -> list[Interaction]:
        t = self._tests.get(token)
        return list(t.interactions) if t else []

    def expired(self, token: str, max_age: float) -> bool:
        t = self._tests.get(token)
        return bool(t and not t.interactions and (self._clock() - t.created) > max_age)


# --------------------------------------------------------------------------
# Guarded real provider (opt-in). Interactsh public API; no-op if unreachable.
# --------------------------------------------------------------------------

class InteractshProvider:
    """Minimal Interactsh client. Network, opt-in. Left as the integration
    seam: wire register/poll against your own or the public Interactsh server.
    Until configured it reports an empty domain and no interactions, so the
    OOBManager degrades safely."""
    def __init__(self, server: str = "", correlation_domain: str = ""):
        self.server = server
        self._domain = correlation_domain

    def domain(self) -> str:
        return self._domain or "oob.invalid"

    def poll(self) -> list:
        # Real impl: GET {server}/poll?id=...&secret=..., decrypt AES, return list.
        # Returns [] here so nothing is fabricated without a configured server.
        return []
