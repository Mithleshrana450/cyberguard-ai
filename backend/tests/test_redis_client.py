"""Redis fallback: outage, recovery, and what /ready reports."""

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core import redis_client as rc


class FlakyRedis(rc._InMemoryRedis):
    def __init__(self):
        super().__init__()
        self.down, self.calls = False, 0

    def __getattribute__(self, name):
        if name in ("incr", "expire", "delete", "get", "setex", "ping"):
            self.calls += 1
            if self.down:
                raise_error = RedisConnectionError("down")

                def fail(*_):
                    raise raise_error
                return fail
        return super().__getattribute__(name)


@pytest.fixture
def pair(monkeypatch):
    client = rc._ResilientRedis("redis://localhost:1/0")
    client._primary = FlakyRedis()
    clock = [1000.0]
    monkeypatch.setattr(rc.time, "monotonic", lambda: clock[0])
    return client, client._primary, clock


def test_recovers_after_an_outage(pair):
    client, server, clock = pair
    assert client.incr("a") == 1 and not client.degraded
    server.down = True
    assert client.incr("a") == 1 and client.degraded  # counted in memory
    before = server.calls
    client.incr("a")
    assert server.calls == before  # Redis is not asked again at once
    server.down = False
    clock[0] += client.RETRY_AFTER
    assert client.incr("a") == 2 and not client.degraded


def test_expiry_missed_during_an_outage_is_set_later(pair):
    client, server, clock = pair
    client.incr("rl:x")
    server.down = True
    client.expire("rl:x", 60)
    assert "rl:x" not in server._expiry
    server.down = False
    clock[0] += client.RETRY_AFTER
    client.ping()
    assert "rl:x" in server._expiry


def test_ready_reports_the_current_state(client, pair, monkeypatch):
    redis, server, _ = pair
    monkeypatch.setattr(rc, "redis_client", redis)
    state = lambda: client.get("/api/v1/ready").json()["checks"]["redis"]  # noqa: E731
    assert state() == "ok"
    server.down = True
    assert state() == "degraded_in_memory_fallback"
    server.down = False
    assert state() == "ok"
