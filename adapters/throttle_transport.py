"""ThrottleTransport — engagement-aware rate control (Phase 10).

Centralized transport wrapper that enforces request budgets and pacing so a
program's "no high-traffic scanning" rule is respected and the target's
stability is prioritized over scan completion:

  - requests-per-second cap (token-bucket) with jitter
  - per-host and global total-request budgets
  - optional max wall-clock duration
  - 429 / 503 backoff honoring Retry-After
  - raises BudgetExceeded when a limit is hit (the engine stops, doesn't spin)

Compose it around any transport (and inside/around UATransport). Clock + sleep
are injectable so it unit-tests without real waiting.
"""
from __future__ import annotations

import random
import time as _time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from engines.evidence import HTTPRequest, HTTPResponse, Transport


class BudgetExceeded(Exception):
    pass


@dataclass
class RateConfig:
    rps: float = 2.0                 # requests per second (global)
    jitter: float = 0.1             # +/- fraction added to the inter-request gap
    max_total: int = 0              # 0 = unlimited
    max_per_host: int = 0           # 0 = unlimited
    max_seconds: float = 0.0        # 0 = unlimited
    backoff_base: float = 1.0       # seconds, doubled per consecutive 429/503
    backoff_max: float = 30.0


@dataclass
class _State:
    total: int = 0
    per_host: dict = field(default_factory=dict)
    last_sent: float = 0.0
    start: float = 0.0
    consecutive_throttles: int = 0


class ThrottleTransport:
    def __init__(self, inner: Transport, config: RateConfig | None = None,
                 clock=_time.monotonic, sleep=_time.sleep):
        self.inner = inner
        self.cfg = config or RateConfig()
        self._clock = clock
        self._sleep = sleep
        self._s = _State(start=clock())

    def stats(self) -> dict:
        return {"total": self._s.total, "per_host": dict(self._s.per_host),
                "elapsed": round(self._clock() - self._s.start, 2)}

    def _host(self, url: str) -> str:
        return (urlparse(url).hostname or "").lower()

    def _check_budgets(self, host: str):
        c = self.cfg
        if c.max_total and self._s.total >= c.max_total:
            raise BudgetExceeded(f"total request budget reached ({c.max_total})")
        if c.max_per_host and self._s.per_host.get(host, 0) >= c.max_per_host:
            raise BudgetExceeded(f"per-host budget reached for {host} ({c.max_per_host})")
        if c.max_seconds and (self._clock() - self._s.start) >= c.max_seconds:
            raise BudgetExceeded(f"time budget reached ({c.max_seconds}s)")

    def _pace(self):
        if self.cfg.rps <= 0:
            return
        gap = 1.0 / self.cfg.rps
        gap *= 1 + random.uniform(-self.cfg.jitter, self.cfg.jitter)
        wait = (self._s.last_sent + gap) - self._clock()
        if wait > 0:
            self._sleep(wait)

    def send(self, request: HTTPRequest) -> HTTPResponse:
        host = self._host(request.url)
        self._check_budgets(host)
        self._pace()

        resp = self.inner.send(request)
        self._s.total += 1
        self._s.per_host[host] = self._s.per_host.get(host, 0) + 1
        self._s.last_sent = self._clock()

        # backoff on throttle signals (honor Retry-After)
        if resp.status_code in (429, 503):
            self._s.consecutive_throttles += 1
            delay = min(self.cfg.backoff_base * (2 ** (self._s.consecutive_throttles - 1)),
                        self.cfg.backoff_max)
            ra = {k.lower(): v for k, v in resp.headers.items()}.get("retry-after")
            if ra:
                try:
                    delay = max(delay, float(ra))
                except ValueError:
                    pass
            self._sleep(delay)
        else:
            self._s.consecutive_throttles = 0
        return resp
