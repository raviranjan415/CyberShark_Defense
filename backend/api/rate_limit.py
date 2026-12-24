"""Per-client API rate limiting (sliding window, in-process). Login already has its own stricter lockout.

Machine/ingest paths are exempt (they have token auth and their own back-pressure). Limit is read per request from
CYBERSHARK_API_RATE_LIMIT_PER_MIN (0 disables). For multi-worker deployments use a shared store (Redis) instead.
"""
from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from typing import Deque, Dict

EXEMPT_PREFIXES = ("/api/v1/ingest", "/api/v1/forwarders", "/api/v1/agents", "/api/v1/hec", "/health", "/ready", "/ws")


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_sweep = 0.0

    def check(self, client: str, limit: int, now: float | None = None, window: float = 60.0) -> int:
        """Returns 0 if allowed, else the number of seconds to wait."""
        now = time.monotonic() if now is None else now
        if now - self._last_sweep > window:  # bound memory: drop idle clients
            for k in [k for k, q in self._hits.items() if not q or q[-1] < now - window]:
                del self._hits[k]
            self._last_sweep = now
        q = self._hits[client]
        while q and q[0] <= now - window:
            q.popleft()
        if len(q) >= limit:
            return max(1, int(q[0] + window - now) + 1)
        q.append(now)
        return 0


limiter = SlidingWindowLimiter()


def configured_limit() -> int:
    try:
        return int(os.environ.get("CYBERSHARK_API_RATE_LIMIT_PER_MIN", "1200"))
    except ValueError:
        return 1200
