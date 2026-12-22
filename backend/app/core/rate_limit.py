"""
Request rate limiting and client-IP resolution.

Fixed-window counters in Redis (atomic INCR + EXPIRE). Falls back to the
in-process store through the resilient client in redis_client.py, which
means limits are per-instance if Redis is down - degraded, not disabled.
"""

from fastapi import Depends, HTTPException, Request, status

from app.core.config import settings
from app.core.redis_client import get_redis


def get_network_ip(request: Request) -> str:
    """IP of the nearest client we can actually trust to be real (the network peer).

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


def get_client_ip(request: Request) -> str:
    """Best-effort end-user IP (for rate limits, login events and audit).

    Behind the Vercel /api rewrite the network peer is Vercel, so with
    TRUST_VERCEL_FORWARDED_FOR the IP Vercel reports is used instead.
    """
    if settings.TRUST_PROXY_HEADERS and settings.TRUST_VERCEL_FORWARDED_FOR:
        vercel_ip = (request.headers.get("x-vercel-forwarded-for") or "").split(",")[0].strip()
        if vercel_ip:
            return vercel_ip[:64]
    return get_network_ip(request)


def _hit(redis_client, key: str, window_seconds: int) -> int:
    count = redis_client.incr(key)
    if count == 1:
        redis_client.expire(key, window_seconds)
    return count


def rate_limit(scope: str, limit: int, window_seconds: int):
    """Dependency factory: at most `limit` requests per `window_seconds` per client IP."""

    def _dependency(request: Request, redis_client=Depends(get_redis)) -> None:
        if not settings.RATE_LIMIT_ENABLED:
            return
        client_ip = get_client_ip(request)
        network_ip = get_network_ip(request)
        over = _hit(redis_client, f"rl:{scope}:{client_ip}", window_seconds) > limit
        if network_ip != client_ip:
            # Client IP came from a forwarded header: also cap the real peer (looser,
            # since many users share a proxy egress IP) so a forged header cannot
            # be used to bypass limits entirely.
            net_limit = limit * max(1, settings.PROXY_NETWORK_LIMIT_MULTIPLIER)
            over = _hit(redis_client, f"rl:{scope}:net:{network_ip}", window_seconds) > net_limit or over
        if over:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too many requests. Please slow down and try again shortly.",
                headers={"Retry-After": str(window_seconds)},
            )

    return _dependency
