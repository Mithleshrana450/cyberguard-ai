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

import logging
import threading
import time

import redis
from redis.exceptions import RedisError

from app.core.config import settings

logger = logging.getLogger(__name__)


class _InMemoryRedis:
    """Thread-safe in-memory Redis stand-in for local dev or when Redis is unavailable."""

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

    def ttl(self, key: str) -> int:
        """Seconds left; -1 when the key never expires, -2 when it does not exist (as in Redis)."""
        with self._lock:
            self._prune(key)
            if key not in self._store:
                return -2
            return int(self._expiry[key] - time.time()) if key in self._expiry else -1

    def ping(self) -> bool:
        return True


class _ResilientRedis:
    """
    Delegates to real Redis and falls back to _InMemoryRedis while Redis is
    unreachable (e.g. a cloud deployment without a provisioned Redis add-on).

    After a failure Redis is left alone for RETRY_AFTER seconds, so an outage
    does not add a connection timeout to every request. Then it is tried again.
    """

    RETRY_AFTER = 15

    def __init__(self, url: str):
        self._primary = redis.from_url(
            url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        self._fallback = _InMemoryRedis()
        self._lock = threading.Lock()
        self._retry_at = 0.0
        # Expiries that could not be set. Without them a counter would never reset.
        self._missed_expiry: dict[str, int] = {}
        self.degraded = False

    def _failed(self, exc: RedisError) -> None:
        with self._lock:
            first, self.degraded = not self.degraded, True
            self._retry_at = time.monotonic() + self.RETRY_AFTER
        if first:
            logger.warning("Redis unavailable (%s); falling back to in-memory store.", type(exc).__name__)

    def _recovered(self) -> None:
        with self._lock:
            missed, self._missed_expiry = self._missed_expiry, {}
            self.degraded = False
        logger.info("Redis is available again.")
        for key, seconds in missed.items():
            self.expire(key, seconds)

    def _call(self, method: str, *args):
        if not self.degraded or time.monotonic() >= self._retry_at:
            try:
                result = getattr(self._primary, method)(*args)
            except RedisError as exc:
                self._failed(exc)
            else:
                if self.degraded:
                    self._recovered()
                return result
        if method == "expire":
            with self._lock:
                self._missed_expiry[args[0]] = args[1]
        return getattr(self._fallback, method)(*args)

    def check(self) -> bool:
        """Ask Redis now, for the readiness check. True when it answers."""
        self._retry_at = 0.0
        self._call("ping")
        return not self.degraded

    def incr(self, key: str) -> int:
        return self._call("incr", key)

    def expire(self, key: str, seconds: int) -> None:
        return self._call("expire", key, seconds)

    def delete(self, key: str) -> None:
        return self._call("delete", key)

    def get(self, key: str):
        return self._call("get", key)

    def setex(self, key: str, seconds: int, value: str) -> None:
        return self._call("setex", key, seconds, value)

    def ttl(self, key: str) -> int:
        return self._call("ttl", key)

    def ping(self) -> bool:
        return self._call("ping")


if not settings.REDIS_URL or settings.REDIS_URL.startswith("memory://"):
    redis_client = _InMemoryRedis()
else:
    redis_client = _ResilientRedis(settings.REDIS_URL)


def count_hit(client, key: str, window_seconds: int, limit: int) -> int:
    """Count one attempt in a window that starts with the first one. Returns the number so far.

    The expiry is a second step after the first count. If the server stops in between, the counter
    would never end and block for good, so a counter over its limit gets a missing expiry again.
    """
    count = client.incr(key)
    if count == 1 or (count > limit and client.ttl(key) == -1):
        client.expire(key, window_seconds)
    return count


def get_redis():
    """
    FastAPI dependency wrapper around the module-level client. Routes use
    Depends(get_redis) instead of importing redis_client directly, so
    tests can override this dependency with a fake in-memory client - the
    same pattern as get_db() being overridable for a test database.
    """
    return redis_client
