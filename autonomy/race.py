"""Race-condition executor (Phase 4) — real concurrency, not a plan.

Fires N identical requests as simultaneously as possible (a barrier synchronizes
the threads so they hit the server together, approximating a single-packet
burst), collects the responses, and detects a state anomaly: more "successes"
than the business rule allows (double-spend, coupon reuse, limit bypass).

Safety: minimum requests to prove the break, safe test accounts / authorized
environments only, never destructive financial/production transactions. A
reproducibility pass confirms the anomaly isn't a fluke.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field

from engines.evidence import HTTPRequest


@dataclass
class RaceResult:
    sent: int
    successes: int
    expected_max: int
    anomaly: bool
    reproduced: bool = False
    statuses: list = field(default_factory=list)


class RaceExecutor:
    def __init__(self, transport, concurrency: int = 20):
        self.transport = transport
        self.concurrency = concurrency

    def _burst(self, request: HTTPRequest, n: int, is_success):
        barrier = threading.Barrier(n)
        results: list = [None] * n
        lock = threading.Lock()

        def worker(i):
            try:
                barrier.wait(timeout=5)
            except Exception:
                pass
            try:
                resp = self.transport.send(request)
            except Exception as e:
                resp = None
            with lock:
                results[i] = resp

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        statuses = [getattr(r, "status_code", 0) for r in results]
        successes = sum(1 for r in results if r is not None and is_success(r))
        return successes, statuses

    def run(self, request: HTTPRequest, is_success=None, expected_max: int = 1,
            n: int | None = None, reproduce: bool = True) -> RaceResult:
        n = n or self.concurrency
        if is_success is None:
            def is_success(r):
                return 200 <= r.status_code < 300
        successes, statuses = self._burst(request, n, is_success)
        anomaly = successes > expected_max
        reproduced = False
        if anomaly and reproduce:
            s2, _ = self._burst(request, n, is_success)
            reproduced = s2 > expected_max
        return RaceResult(sent=n, successes=successes, expected_max=expected_max,
                          anomaly=anomaly, reproduced=reproduced, statuses=statuses)
