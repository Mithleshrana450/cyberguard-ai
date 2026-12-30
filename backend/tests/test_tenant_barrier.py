"""PostgreSQL keeps organizations apart even when a query forgets to (app/core/tenant_barrier.py)."""

import uuid

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.core import tenancy, tenant_barrier
from app.core.config import settings
from app.db.base import Base
from app.models.asset import Asset
from app.models.incident import Incident, IncidentNote
from app.models.organization import Organization, OrganizationMember
from app.models.user import User
from tests.conftest import TEST_DATABASE_URL, TestingSessionLocal, make_verified_asset
from tests.test_vulnerabilities import _signup

pytestmark = pytest.mark.skipif(not TEST_DATABASE_URL, reason="needs PostgreSQL")
API = "/api/v1"
NO_ACCESS = {"refresh_tokens", "two_factor", "two_factor_backup_codes"}
SHARED = {"kev_entries", "platform_settings"}


@pytest.fixture()
def two(client):
    """Two organizations with an asset and an incident each: {name: (headers, organization id, user id)}."""
    result = {}
    for name in ("red", "blue"):
        h = _signup(client, f"{name}@barrier.example.com")
        make_verified_asset(client, h)
        r = client.post(f"{API}/incidents", json={"title": f"{name} secret", "description": "x", "severity": "high"}, headers=h)
        client.post(f"{API}/incidents/{r.json()['id']}/notes", json={"content": f"{name} note"}, headers=h)
        with TestingSessionLocal() as db:
            user = db.query(User).filter(User.email == f"{name}@barrier.example.com").one()
            member = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).one()
            result[name] = (h, member.organization_id, user.id)
    return result


@pytest.fixture()
def inside(two):
    with TestingSessionLocal() as db:
        tenant_barrier.enter(db, two["red"][1], two["red"][2])
        yield db


def test_every_table_has_a_rule_or_is_known_to_be_shared():
    with TestingSessionLocal() as db:
        protected = {n for (n,) in db.execute(text(
            "SELECT c.relname FROM pg_class c WHERE c.relrowsecurity AND EXISTS "
            "(SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)"))}
        readable = {n for (n,) in db.execute(text(
            "SELECT table_name FROM information_schema.role_table_grants WHERE grantee = :r AND privilege_type = 'SELECT'"),
            {"r": tenant_barrier.ROLE})}
    tables = set(Base.metadata.tables)
    assert tables - protected == NO_ACCESS | SHARED, "A new table needs a row rule in a migration"
    assert readable == tables - NO_ACCESS


def test_a_query_without_a_filter_sees_one_organization(two, inside):
    for table in Base.metadata.tables.values():
        if "organization_id" in table.c:
            orgs = set(inside.execute(select(table.c.organization_id)).scalars())
            assert orgs <= {two["red"][1]}, table.name
    assert [i.title for i in inside.query(Incident)] == ["red secret"]
    assert inside.query(Asset).count() == 1
    assert inside.query(Organization.id).scalar() == two["red"][1]
    assert [u.id for u in inside.query(User)] == [two["red"][2]]
    assert inside.query(func.count(IncidentNote.id)).scalar() == 1


def test_it_holds_after_commit_and_rollback(two, inside):
    for end in (inside.commit, inside.rollback, inside.commit):
        end()
        assert inside.query(Incident).count() == 1


def test_nothing_is_left_on_the_connection(two):
    one = create_engine(TEST_DATABASE_URL, pool_size=1, max_overflow=0)  # so the next session gets the same connection
    try:
        with Session(one) as db:
            tenant_barrier.enter(db, two["red"][1])
            assert db.query(Incident).count() == 1
            db.commit()
        with Session(one) as db:
            assert db.query(Incident).count() == 2
    finally:
        one.dispose()


def _role(db) -> str:
    return db.execute(text("SELECT current_user")).scalar()


def test_agents_log_keys_and_jobs_are_inside_too(client, two):
    from app.models.job import Job, JobKind
    from app.services import endpoint_service, job_runner, siem_pipeline

    h, org, user = two["red"]
    key = client.post(f"{API}/siem/sources", json={"name": "k"}, headers=h).json()["key"]
    token = client.post(f"{API}/endpoints/tokens", json={"name": "t", "expires_in_hours": 1, "max_uses": 1}, headers=h).json()
    device = client.post(f"{API}/endpoints/agent/enroll", json={
        "token": token["token"], "machine_key": "a" * 64, "hostname": "pc", "platform": "linux"}).json()["credential"]
    for enter in (
        lambda db: siem_pipeline.authenticate_key(db, key),
        lambda db: endpoint_service.authenticate_device(db, device),
        lambda db: job_runner._context_for(db, Job(organization_id=org, created_by=user, kind=JobKind.SCAN)),
    ):
        with TestingSessionLocal() as db:
            assert _role(db) != tenant_barrier.ROLE
            enter(db)
            assert _role(db) == tenant_barrier.ROLE
            assert db.query(Incident).count() == 1


def test_writing_into_another_organization_fails(two, inside):
    blue = two["blue"][1]
    assert inside.query(Incident).filter(Incident.title == "blue secret").update({"title": "x"}) == 0
    assert inside.query(Incident).filter(Incident.title == "blue secret").delete() == 0
    with pytest.raises(ProgrammingError, match="row-level security"):
        inside.query(Incident).update({"organization_id": blue})
    inside.rollback()
    inside.add(Incident(organization_id=blue, created_by=two["red"][2], title="x", description="x", severity="low"))
    with pytest.raises(ProgrammingError, match="row-level security"):
        inside.flush()


def test_sign_in_secrets_are_out_of_reach(inside):
    for name in NO_ACCESS:
        with pytest.raises(ProgrammingError, match="permission denied"):
            inside.execute(text(f"SELECT 1 FROM {name}"))
        inside.rollback()
    for statement in ("UPDATE users SET role = 'admin'", "DELETE FROM audit_logs", "DELETE FROM organizations"):
        with pytest.raises(ProgrammingError, match="permission denied"):
            inside.execute(text(statement))
        inside.rollback()


def test_no_organization_means_no_rows(two):
    with TestingSessionLocal() as db:
        db.execute(text("SELECT set_config('role', :r, true)"), {"r": tenant_barrier.ROLE})
        for name in ("incidents", "assets", "organizations", "users", "audit_logs"):
            assert db.execute(text(f"SELECT count(*) FROM {name}")).scalar() == 0


@pytest.fixture()
def forgetful(monkeypatch):
    """The mistake this is for: a page that loads a record by its id and does not check whose it is."""
    def careless(db, model, raw_id, ctx, label="Record"):
        found = db.query(model).filter(model.id == uuid.UUID(str(raw_id))).first()
        if found is None:
            raise tenancy.HTTPException(404, f"{label} not found.")
        return found

    from app.api.v1 import assets

    monkeypatch.setattr(assets, "get_owned_or_404", careless)


def test_a_forgotten_check_in_the_app_does_not_leak(client, two, forgetful, monkeypatch):
    with TestingSessionLocal() as db:
        asset = db.query(Asset.id).filter(Asset.organization_id == two["blue"][1]).scalar()
    red, blue = two["red"][0], two["blue"][0]
    assert client.get(f"{API}/assets/{asset}", headers=blue).status_code == 200
    assert client.get(f"{API}/assets/{asset}", headers=red).status_code == 404
    monkeypatch.setattr(settings, "DATABASE_TENANT_BARRIER", False)
    assert client.get(f"{API}/assets/{asset}", headers=red).status_code == 200  # the mistake is real
