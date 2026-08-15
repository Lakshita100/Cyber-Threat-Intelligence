"""Authentication and rate limiting for admin (mutation) API endpoints.

Authentication is an opt-in shared API key sent in the ``X-API-Key`` header.
When no ``API_KEY`` is configured (the default) the dependency passes through,
preserving the existing no-auth local workflow. Rate limiting is a simple
in-memory sliding-window counter keyed by client IP, applied to the same admin
endpoints. Both are deliberately lightweight: there is no user store in the
platform yet.
"""

from collections import defaultdict
from time import monotonic

from fastapi import Header, HTTPException, Request

from app.core.config import settings


def require_admin_key(
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> None:
    """Reject admin mutations unless a valid API key is presented.

    With no ``API_KEY`` configured the check is disabled so local/demo usage
    keeps working unchanged.
    """
    if not settings.api_key:
        return
    if x_api_key != settings.api_key:
        raise HTTPException(status_code=401, detail="invalid or missing API key")


class _SlidingWindow:
    """Fixed-window-per-slot limiter keyed on client address."""

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self._limit = limit
        self._window = window_seconds
        self._hits: dict[str, list[float]] = defaultdict(list)

    def allow(self, key: str) -> bool:
        now = monotonic()
        bucket = self._hits[key]
        cutoff = now - self._window
        while bucket and bucket[0] < cutoff:
            bucket.pop(0)
        if len(bucket) >= self._limit:
            return False
        bucket.append(now)
        return True


_limits: dict[int, _SlidingWindow] = {}


def rate_limit_admin(request: Request) -> None:
    """Limit admin mutations per client IP to the configured per-minute rate."""
    limit = max(1, settings.api_admin_rate_limit_per_minute)
    limiter = _limits.get(limit)
    if limiter is None:
        limiter = _SlidingWindow(limit)
        _limits[limit] = limiter
    client_ip = request.client.host if request.client else "unknown"
    if not limiter.allow(client_ip):
        raise HTTPException(status_code=429, detail="rate limit exceeded")


__all__ = ["rate_limit_admin", "require_admin_key"]