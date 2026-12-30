"""The built-in scheduler and the shared maintenance run (app/services/maintenance.py)."""

import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.core.config import settings
from app.models.job import Job, ScanSchedule
from app.services import incident_service, job_runner, kev_service, maintenance, schedule_service
from tests.conftest import TEST_DATABASE_URL, TestingSessionLocal, engine, make_verified_asset
from tests.test_vulnerabilities import CRON, GOOD_HEADERS, FakeSite, _make_due, _schedule, _signup

TICK = "/api/v1/internal/cron/tick"
postgres_only = pytest.mark.skipif(not TEST_DATABASE_URL, reason="needs PostgreSQL")


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setattr(kev_service, "sync_if_due", lambda db: None)
    monkeypatch.setattr(maintenance, "session_factory", TestingSessionLocal)
    monkeypatch.setattr(settings, "CRON_SECRET", CRON)


@pytest.fixture()
def due_schedule(client, monkeypatch):
    h = _signup(client, "timer@sched.example.com")
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    sid = _schedule(client, h, make_verified_asset(client, h)).json()["id"]
    _make_due(sid)
    return h, sid


def _tick(client):
    return client.post(TICK, headers={"X-Cron-Secret": CRON})


def _run_until(monkeypatch, runs: int, **kwargs) -> maintenance.Scheduler:
    """Start a scheduler, wait until it has made `runs` runs, and stop it."""
    done, count, real = threading.Event(), [0], maintenance.run_tick

    def counted(db):
        try:
            return real(db)
        finally:
            count[0] += 1
            if count[0] >= runs:
                done.set()

    monkeypatch.setattr(maintenance, "run_tick", counted)
    scheduler = maintenance.Scheduler(**kwargs).start()
    try:
        assert done.wait(20)
    finally:
        scheduler.stop()
    return scheduler


def test_a_due_scan_starts_without_any_request(client, due_schedule, monkeypatch):
    h, sid = due_schedule
    scheduler = _run_until(monkeypatch, 1, minutes=60, first_after=0)
    assert not scheduler._thread.is_alive()
    (job,) = client.get("/api/v1/jobs", headers=h).json()
    assert job["schedule_id"] == sid and job["status"] == "succeeded"
    assert _tick(client).json()["schedules"]["due"] == 0


def test_the_scheduler_carries_on_after_an_error(monkeypatch):
    def broken():
        raise RuntimeError("no database")

    calls = []
    monkeypatch.setattr(maintenance, "session_factory", lambda: calls.append(1) or (
        broken() if len(calls) == 1 else TestingSessionLocal()))
    _run_until(monkeypatch, 1, minutes=0.001, first_after=0)
    assert len(calls) >= 2


def test_when_it_is_off(monkeypatch):
    assert maintenance.start_scheduler() is None  # JOBS_INLINE, as in all tests
    monkeypatch.setattr(settings, "JOBS_INLINE", False)
    monkeypatch.setattr(settings, "SCHEDULER_INTERVAL_MINUTES", 0)
    assert maintenance.start_scheduler() is None
    monkeypatch.setattr(settings, "SCHEDULER_INTERVAL_MINUTES", 15)
    scheduler = maintenance.start_scheduler()
    assert scheduler._thread.is_alive()
    scheduler.stop()
    assert not scheduler._thread.is_alive()


def test_only_one_run_at_a_time_in_a_process(client, due_schedule):
    with maintenance._running:
        r = _tick(client)
        assert r.status_code == 200 and r.json() == {"busy": True}
    assert _tick(client).json()["schedules"]["started"] == 1


@postgres_only
def test_only_one_run_at_a_time_between_servers(client, due_schedule):
    with engine.connect() as other, other.begin():
        assert other.execute(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": maintenance.LOCK_ID}).scalar()
        assert _tick(client).json() == {"busy": True}
    assert _tick(client).json()["schedules"]["started"] == 1  # given back
    assert _tick(client).json()["schedules"]["started"] == 0


def test_one_broken_step_does_not_stop_the_others(client, due_schedule, monkeypatch):
    def broken(db):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(schedule_service, "run_due", broken)
    monkeypatch.setattr(incident_service, "notify_overdue", lambda db: 7)
    r = _tick(client)
    assert r.status_code == 500  # so that the GitHub workflow reports it
    assert r.json()["failed"] == ["schedules"] and r.json()["overdue_incidents"] == 7
    assert "secret detail" not in r.text


@postgres_only
def test_two_runs_at_the_same_moment_start_a_scan_once(client, due_schedule, monkeypatch):
    """Also without the lock around the whole run: each has seen the due schedule before either one takes it."""
    _, sid = due_schedule
    monkeypatch.setattr(job_runner, "dispatch", lambda job_id: None)  # only count the jobs
    both, seen = threading.Barrier(2), threading.local()

    def run():
        with TestingSessionLocal() as db:
            real_query = db.query

            def query(*entities):
                # The first query finds what is due; hold every later one until both runs have done that.
                if getattr(seen, "n", 0) == 1:
                    both.wait(10)
                seen.n = getattr(seen, "n", 0) + 1
                return real_query(*entities)

            db.query = query
            results.append(schedule_service.run_due(db))

    results: list = []
    threads = [threading.Thread(target=run) for _ in range(2)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(r["started"] for r in results) == [0, 1]
    with TestingSessionLocal() as db:
        assert db.query(Job).filter(Job.schedule_id == uuid.UUID(sid)).count() == 1
        assert db.get(ScanSchedule, uuid.UUID(sid)).next_run_at > datetime.now(timezone.utc) + timedelta(days=6)


def test_the_app_starts_and_stops_the_scheduler(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app

    events = []

    class Fake:
        def stop(self):
            events.append("stopped")

    monkeypatch.setattr(maintenance, "start_scheduler", lambda: events.append("started") or Fake())
    with TestClient(app):
        assert events == ["started"]
    assert events == ["started", "stopped"]
