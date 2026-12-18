"""A small in-memory rate limiter.

A scanner makes real network requests, so it must not be usable as a flood tool.
This allows each client at most N scans per rolling minute. It keeps its counts
in memory only: restarting the server resets them (fine for a learning project;
a real service would use a shared store such as Redis).
"""

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app.config import get_settings

WINDOW_SECONDS = 60.0


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client: str, limit: int, now: float | None = None) -> float:
        """Record a hit. Returns 0 if allowed, otherwise seconds to wait."""
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits[client]
            while hits and now - hits[0] >= WINDOW_SECONDS:
                hits.popleft()
            if len(hits) >= limit:
                return WINDOW_SECONDS - (now - hits[0])
            hits.append(now)
            return 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def _who(request: Request) -> str:
    key = getattr(request.state, "client_key", None)
    if key:
        return key
    return request.client.host if request.client else "unknown"


def rate_limit(request: Request) -> None:
    """FastAPI dependency: add it to a route to protect that route.

    Module 8: when API keys are on, auth.guard() puts the key's name in request.state.client_key,
    so every customer has their own allowance. Otherwise the caller's IP address is used.
    """
    client = _who(request)
    wait = limiter.check(client, get_settings().rate_limit_per_minute)
    if wait > 0:
        raise HTTPException(
            status_code=429,
            detail=f"Too many scans. Please wait {int(wait) + 1} seconds and try again.",
            headers={"Retry-After": str(int(wait) + 1)},
        )


def rate_limit_active(request: Request) -> None:
    """A much stricter limit for Module 7, because every active scan sends ~25 requests to someone's server."""
    client = _who(request) + ":active"
    wait = limiter.check(client, get_settings().active_rate_limit_per_minute)
    if wait > 0:
        raise HTTPException(
            status_code=429,
            detail=f"Active scans are limited. Please wait {int(wait) + 1} seconds and try again.",
            headers={"Retry-After": str(int(wait) + 1)},
        )
