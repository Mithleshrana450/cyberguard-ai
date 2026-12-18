"""
Redis client.

Why Redis for brute-force detection instead of just querying Postgres:
Counting "how many failed logins from this IP in the last 5 minutes" is a
query Postgres CAN do, but Redis is purpose-built for it - INCR is an
atomic, single-operation counter increment, and EXPIRE gives us automatic
cleanup (the counter just vanishes after the time window, no cron job or
cleanup query needed). This is the classic Redis use case: fast, ephemeral,
high-frequency counters that don't need to survive forever.

redis-py's connection pool handles concurrency internally, so a single
module-level client (rather than a per-request dependency like get_db) is
the normal pattern here - unlike Postgres sessions, Redis connections
don't need per-request isolation.
"""

import threading
import time

import redis

from app.core.config import settings


class _InMemoryRedis:
    """Thread-safe in-memory Redis stand-in for local dev when REDIS_URL=memory://."""

    def __init__(self):
        self._lock = threading.Lock()
        self._store: dict[str, str] = {}
        self._expiry: dict[str, float] = {}

    def _prune(self, key: str) -> None:
        if key in self._expiry and time.time() > self._expiry[key]:
            self._store.pop(key, None)
            self._expiry.pop(key, None)

    def incr(self, key: str) -> int:
        with self._lock:
            self._prune(key)
            current = int(self._store.get(key, 0))
            self._store[key] = str(current + 1)
            return current + 1

    def expire(self, key: str, seconds: int) -> None:
        with self._lock:
            self._expiry[key] = time.time() + seconds

    def delete(self, key: str) -> None:
        with self._lock:
            self._store.pop(key, None)
            self._expiry.pop(key, None)

    def get(self, key: str):
        with self._lock:
            self._prune(key)
            return self._store.get(key)

    def setex(self, key: str, seconds: int, value: str) -> None:
        with self._lock:
            self._store[key] = value
            self._expiry[key] = time.time() + seconds

    def ping(self) -> bool:
        return True


if settings.REDIS_URL.startswith("memory://"):
    redis_client = _InMemoryRedis()
else:
    redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)


def get_redis():
    """
    FastAPI dependency wrapper around the module-level client. Routes use
    Depends(get_redis) instead of importing redis_client directly, so
    tests can override this dependency with a fake in-memory client - the
    same pattern as get_db() being overridable for a test database.
    """
    return redis_client
