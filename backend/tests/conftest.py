"""
Shared test fixtures.

Why this file exists (and why it fixes the "no such table" bug):
pytest only auto-discovers `autouse` fixtures within the SAME file, or in
a conftest.py that applies to the whole test directory. Previously, the
setup_db fixture lived inside test_auth.py, so it only ran for tests in
that file - any other test file (like test_dashboard.py) that imported
`client` from test_auth.py got a client pointed at a database with no
tables created, causing "no such table: users" errors.

Moving the test engine, session override, and setup_db fixture here makes
them apply automatically to every test file in tests/, regardless of
which file the test lives in.
"""

import io
import os
import subprocess
import sys
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models as _models  # noqa: F401 - registers User/RefreshToken on Base.metadata
from app.core.redis_client import get_redis
from app.db.base import Base
from app.db.session import get_db
from app.main import app

# TEST_DATABASE_URL runs the same tests on another EMPTY database, e.g. PostgreSQL as in production.
# Every table in it is emptied after each test. The user needs superuser rights there.
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")
engine = create_engine(TEST_DATABASE_URL) if TEST_DATABASE_URL else create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """On PostgreSQL the tables come from the real migrations, with their triggers, as in production."""
    if TEST_DATABASE_URL:
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       env={**os.environ, "DATABASE_URL": TEST_DATABASE_URL})
        _empty_tables()


def unlock_log(db) -> None:
    """Switch off the append-only protection for one transaction, as someone with full database rights could."""
    if TEST_DATABASE_URL:
        db.execute(text("SET LOCAL session_replication_role = replica"))
        return
    for table in ("forensic_custody_log", "forensic_notes"):
        for op in ("update", "delete"):
            db.execute(text(f"DROP TRIGGER {table}_no_{op}"))


def _empty_tables() -> None:
    """Much faster on PostgreSQL than deleting and creating all tables for every test."""
    with engine.begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout = '10s'"))
        connection.execute(text("SET LOCAL session_replication_role = replica"))  # any order, despite foreign keys
        connection.execute(text(";".join(f'DELETE FROM "{name}"' for name in Base.metadata.tables)))


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


class FakeResponse:
    """Stands in for a `requests` answer: what net_safety.read_text_capped reads, and `text`."""

    deadline = None
    encoding = "utf-8"

    def __init__(self, status_code=200, headers=None, text="", url=""):
        self.status_code, self.headers, self.text, self.url = status_code, headers or {}, text, url
        self._body = io.BytesIO(text.encode())
        self.raw = self

    def read(self, amt=None, decode_content=None):
        return self._body.read(amt)

    def close(self):
        pass


class FakeRedis:
    """
    Minimal in-memory stand-in for redis-py's client, implementing just the
    operations this project actually uses: incr/expire/delete (Module 4's
    brute-force counter) and get/setex (Module 5's lookup cache). Good
    enough for tests without needing a real Redis server, and without
    adding a heavier third-party fake-redis dependency to the project.

    Real redis-py, with decode_responses=True, stores everything as
    strings internally (even integers get returned as string digits) - we
    mirror that here with a single dict so callers can't accidentally rely
    on Python type distinctions real Redis wouldn't give them either.
    """

    def __init__(self):
        self._store: dict[str, str] = {}
        self._expiry: dict[str, float] = {}

    def _check_expired(self, key: str):
        if key in self._expiry and time.time() > self._expiry[key]:
            self._store.pop(key, None)
            self._expiry.pop(key, None)

    def incr(self, key: str) -> int:
        self._check_expired(key)
        current = int(self._store.get(key, 0))
        self._store[key] = str(current + 1)
        return current + 1

    def expire(self, key: str, seconds: int) -> None:
        self._expiry[key] = time.time() + seconds

    def delete(self, key: str) -> None:
        self._store.pop(key, None)
        self._expiry.pop(key, None)

    def get(self, key: str):
        self._check_expired(key)
        return self._store.get(key)

    def ttl(self, key: str) -> int:
        self._check_expired(key)
        if key not in self._store:
            return -2
        return int(self._expiry[key] - time.time()) if key in self._expiry else -1

    def setex(self, key: str, seconds: int, value: str) -> None:
        self._store[key] = value
        self._expiry[key] = time.time() + seconds


fake_redis = FakeRedis()


def override_get_redis():
    return fake_redis


app.dependency_overrides[get_db] = override_get_db
app.dependency_overrides[get_redis] = override_get_redis


@pytest.fixture(autouse=True)
def setup_db(request, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(settings, "TURNSTILE_SECRET_KEY", "")
    monkeypatch.setattr(settings, "BREVO_API_KEY", "")
    monkeypatch.setattr(settings, "RESEND_API_KEY", "")
    monkeypatch.setattr(settings, "SMTP_SERVER", "")
    monkeypatch.setattr(settings, "AI_API_KEY", "")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "")
    # Phase 4.4: no real reputation lookups in tests; tests set keys and fake HTTP explicitly.
    for key in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.setattr(settings, key, "")
    from app.services import ti_providers

    def _no_provider_http(*args, **kwargs):
        raise AssertionError("tests must not call real threat-intel providers")

    monkeypatch.setattr(ti_providers, "_http_get", _no_provider_http)
    monkeypatch.setattr(ti_providers, "_http_post", _no_provider_http)

    if request.module.__name__ != "tests.test_auth":
        from app.services import auth_service

        orig_register = auth_service.register_user

        def _register_and_verify(db, email, password, full_name, **kwargs):
            user = orig_register(db, email, password, full_name, **kwargs)
            user.is_verified = True
            user.verification_code = None
            user.verification_expires_at = None
            db.commit()
            db.refresh(user)
            return user

        monkeypatch.setattr(auth_service, "register_user", _register_and_verify)

    # Offline DNS: tests must never depend on real name resolution. Any
    # hostname resolves to a public documentation-range-free address; tests
    # that exercise the SSRF guard override this explicitly.
    from app.core import net_safety

    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["93.184.215.14"])

    # Phase 4.1: background jobs run synchronously on the test database.
    from app.services import dns_check, job_runner

    monkeypatch.setattr(settings, "JOBS_INLINE", True)
    monkeypatch.setattr(job_runner, "session_factory", TestingSessionLocal)

    # Phase 4.2: no real DNS lookups; tests that exercise DNS checks override this.
    def _no_dns(name, rtype):
        raise dns_check.DnsUnavailable("offline tests")

    monkeypatch.setattr(dns_check, "_query", _no_dns)

    if not TEST_DATABASE_URL:
        Base.metadata.create_all(bind=engine)
    fake_redis._store.clear()
    fake_redis._expiry.clear()

    from app.services.platform_settings import seed_default_settings

    db = TestingSessionLocal()
    seed_default_settings(db)
    db.close()

    yield
    if TEST_DATABASE_URL:
        _empty_tables()
    else:
        Base.metadata.drop_all(bind=engine)


@pytest.fixture
def client():
    return TestClient(app)


def set_org_role(email: str, role: str) -> None:
    """Set the role a user holds in the organization they own (created at
    registration). Used to test organization-level RBAC: e.g. a member who
    was invited as a 'viewer'."""
    from app.models.organization import OrganizationMember, OrgRole
    from app.models.user import User

    db = TestingSessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).update(
            {"role": OrgRole(role)}, synchronize_session=False
        )
        db.commit()
    finally:
        db.close()


def make_verified_asset(client, headers: dict, host: str = "example.com", asset_type: str = "domain",
                        method: str = "dns_txt", **fields) -> str:
    """Create an asset through the API, then mark its ownership verified
    directly in the DB (as a successful DNS/HTTP check would). Returns its id."""
    from datetime import datetime, timezone

    from app.models.asset import Asset, VerificationMethod, VerificationStatus

    res = client.post("/api/v1/assets", json={"asset_type": asset_type, "identifier": host, **fields}, headers=headers)
    assert res.status_code == 201, res.text
    asset_id = res.json()["id"]
    db = TestingSessionLocal()
    try:
        import uuid as _uuid

        db.query(Asset).filter(Asset.id == _uuid.UUID(asset_id)).update({
            "verification_status": VerificationStatus.VERIFIED,
            "verification_method": VerificationMethod(method),
            "verified_at": datetime.now(timezone.utc),
        })
        db.commit()
    finally:
        db.close()
    return asset_id


def scan_body(target_url: str, asset_id: str) -> dict:
    return {"target_url": target_url, "asset_id": asset_id, "authorization_confirmed": True}


REFRESH_COOKIE = "cg_refresh"


def session_from_login(response) -> dict:
    """Login/refresh response -> {access_token, csrf_token, refresh} (refresh = raw httpOnly cookie value)."""
    assert response.status_code == 200, response.text
    body = response.json()
    assert "refresh_token" not in body
    return {**body, "refresh": response.cookies.get(REFRESH_COOKIE)}


def post_with_session(client, path: str, refresh: str | None, csrf: str | None):
    """POST to a cookie-authenticated auth endpoint with an explicit cookie and CSRF header."""
    client.cookies.clear()
    if refresh is not None:
        client.cookies.set(REFRESH_COOKIE, refresh)
    headers = {"X-CSRF-Token": csrf} if csrf is not None else {}
    try:
        return client.post(path, headers=headers)
    finally:
        client.cookies.clear()
