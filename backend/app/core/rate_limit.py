"""
Request rate limiting and client-IP resolution.

Fixed-window counters in Redis (atomic INCR + EXPIRE). Falls back to the
in-process store through the resilient client in redis_client.py, which
means limits are per-instance if Redis is down - degraded, not disabled.
"""

from fastapi import Depends, HTTPException, Request, status

from app.core.config import settings
from app.core.redis_client import get_redis


def get_client_ip(request: Request) -> str:
    """Best-effort client IP.

    X-Forwarded-For is only honoured when TRUST_PROXY_HEADERS is enabled,
    because any client can send that header. Preference order:
      1. CF-Connecting-IP (set by Cloudflare, which fronts Render).
      2. The RIGHT-most X-Forwarded-For entry - the one appended by the
         nearest trusted proxy. Left-most entries are client-controlled
         and trivially spoofed, so they are never used.
    """
    if settings.TRUST_PROXY_HEADERS:
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip:
            return cf_ip.strip()[:64]
        xff = request.headers.get("x-forwarded-for")
        if xff:
            hops = [h.strip() for h in xff.split(",") if h.strip()]
            if hops:
                return hops[-1][:64]
    return (request.client.host if request.client else "unknown")[:64]


def rate_limit(scope: str, limit: int, window_seconds: int):
    """Dependency factory: at most `limit` requests per `window_seconds` per client IP."""

    def _dependency(request: Request, redis_client=Depends(get_redis)) -> None:
        if not settings.RATE_LIMIT_ENABLED:
            return
        key = f"rl:{scope}:{get_client_ip(request)}"
        count = redis_client.incr(key)
        if count == 1:
            redis_client.expire(key, window_seconds)
        if count > limit:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too many requests. Please slow down and try again shortly.",
                headers={"Retry-After": str(window_seconds)},
            )

    return _dependency
