"""Deleting your own account: what goes, what stays, what stops it, and other organizations are never touched."""

import uuid

import pytest
from sqlalchemy import func, select

from app.db.base import Base
from app.models.admin import AuditLog
from app.models.incident import IncidentEvent
from app.models.job import ScanSchedule
from app.models.organization import Invitation, MemberStatus, Organization, OrganizationMember, OrgRole
from app.models.security_event import LoginEvent
from app.models.user import User, UserRole
from app.services import account_deletion, two_factor
from tests.conftest import TestingSessionLocal, make_verified_asset, post_with_session, session_from_login

API = "/api/v1"
PASSWORD = "Str0ng!Passw0rd"
TARA, SAM = "tara@example.com", "sam@example.com"


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


def _login(client, email=TARA):
    client.cookies.clear()
    return client.post(f"{API}/auth/login", json={"email": email, "password": PASSWORD})


def _signup(client, email=TARA, name="Tara Test"):
    r = client.post(f"{API}/auth/register", json={"email": email, "password": PASSWORD, "full_name": name})
    assert r.status_code in (200, 201), r.text
    return {"Authorization": f"Bearer {_login(client, email).json()['access_token']}"}


def _user(db, email):
    return db.query(User).filter(User.email == email).one()


def _org_of(db, email):
    return db.query(OrganizationMember).filter(OrganizationMember.user_id == _user(db, email).id).first().organization_id


def _join(db, email, org_id, role=OrgRole.SECURITY_ANALYST, status=MemberStatus.ACTIVE):
    member = OrganizationMember(organization_id=org_id, user_id=_user(db, email).id, role=role, status=status)
    db.add(member)
    db.commit()
    return member


def _delete(client, h, password=PASSWORD, code="", orgs=None):
    if orgs is None:
        orgs = [o["id"] for o in client.get(f"{API}/auth/account/deletion", headers=h).json()["organizations_deleted"]]
    return client.post(f"{API}/auth/account/delete", headers=h,
                       json={"password": password, "code": code, "organizations_deleted": orgs})


def test_deletes_the_person_and_their_own_organization(client, db):
    h = _signup(client)
    session = session_from_login(_login(client))
    org_id, user_id = _org_of(db, TARA), _user(db, TARA).id
    make_verified_asset(client, h)
    client.post(f"{API}/incidents", json={"title": "x", "description": "d", "severity": "high"}, headers=h)
    r = _delete(client, h)
    assert r.status_code == 204, r.text
    assert 'cg_refresh=""' in r.headers["set-cookie"]
    db.expire_all()
    assert db.get(Organization, org_id) is None
    left = db.get(User, user_id)
    assert (left.full_name, left.is_active, left.is_verified, left.role) == ("Deleted user", False, False, UserRole.VIEWER)
    assert left.email.endswith("@deleted.invalid") and left.deleted_at is not None
    assert db.query(LoginEvent).count() == 0
    assert client.get(f"{API}/auth/me", headers=h).status_code == 401
    assert post_with_session(client, f"{API}/auth/refresh", session["refresh"], session["csrf_token"]).status_code == 401
    # Nothing of the person is left in any text of the database.
    for table in Base.metadata.sorted_tables:
        for row in db.execute(select(table)):
            assert not any(isinstance(v, str) and (TARA in v.lower() or "Tara Test" in v) for v in row), (table.name, row)
    assert _login(client).status_code == 401
    # The address can be used for a new, empty account.
    _signup(client)
    assert _user(db, TARA).id != user_id


def test_every_organization_table_is_emptied_and_others_are_untouched(client, db):
    """Counts rows per organization before and after, over all tables that belong to one."""
    owned = [t for t in Base.metadata.sorted_tables if "organization_id" in t.c]

    def counts(org_id):
        return {t.name: db.scalar(select(func.count()).select_from(t).where(t.c.organization_id == org_id)) for t in owned}

    h, other = _signup(client), _signup(client, SAM, "Sam")
    for headers in (h, other):
        make_verified_asset(client, headers)
        client.post(f"{API}/incidents", json={"title": "x", "description": "d", "severity": "high"}, headers=headers)
        client.post(f"{API}/organizations/current/departments", json={"name": "IT"}, headers=headers)
    mine, theirs = _org_of(db, TARA), _org_of(db, SAM)
    before = counts(theirs)
    assert sum(counts(mine).values()) > 5
    assert _delete(client, h).status_code == 204
    db.expire_all()
    assert not any(counts(mine).values())
    assert counts(theirs) == before
    assert _login(client, SAM).status_code == 200


def test_wrong_password_or_changed_list_deletes_nothing(client, db):
    h = _signup(client)
    assert _delete(client, h, password="wrong").status_code == 400
    assert _delete(client, h, orgs=[]).status_code == 409
    assert _delete(client, h, orgs=[str(uuid.uuid4())]).status_code == 409
    assert client.post(f"{API}/auth/account/delete", json={"password": PASSWORD, "organizations_deleted": []}).status_code == 401
    assert client.get(f"{API}/auth/me", headers=h).status_code == 200
    assert db.query(Organization).count() == 1


def test_two_factor_is_needed_when_it_is_on(client, db):
    h = _signup(client)
    secret = client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h).json()["secret"]
    step = int(two_factor.time.time()) // 30
    codes = client.post(f"{API}/auth/two-factor/enable", json={"code": two_factor.code_at(secret, step)},
                        headers=h).json()["backup_codes"]
    assert client.get(f"{API}/auth/account/deletion", headers=h).json()["two_factor"] is True
    assert _delete(client, h).status_code == 400
    assert _delete(client, h, code="ZZZZZ-ZZZZZ").status_code == 400
    assert _delete(client, h, code=codes[0]).status_code == 204


def test_the_only_owner_must_hand_over_first(client, db):
    h = _signup(client)
    _signup(client, SAM, "Sam")
    org_id = _org_of(db, TARA)
    # A suspended owner cannot take care of the organization, so it does not count.
    member = _join(db, SAM, org_id, OrgRole.OWNER, MemberStatus.SUSPENDED)
    preview = client.get(f"{API}/auth/account/deletion", headers=h).json()
    assert [o["id"] for o in preview["organizations_blocking"]] == [str(org_id)] and not preview["organizations_deleted"]
    r = _delete(client, h)
    assert r.status_code == 409 and "only owner" in r.json()["detail"]
    member.status = MemberStatus.ACTIVE
    db.commit()
    assert _delete(client, h).status_code == 204
    db.expire_all()
    assert db.get(Organization, org_id) is not None
    assert db.query(OrganizationMember).filter(OrganizationMember.organization_id == org_id).count() == 1


def test_shared_records_stay_without_the_name(client, db):
    h = _signup(client)
    boss = _signup(client, SAM, "Sam")
    shared, own = _org_of(db, SAM), _org_of(db, TARA)
    member = _join(db, TARA, shared)
    in_shared = {**h, "X-Organization-Id": str(shared)}
    asset_id = make_verified_asset(client, boss)
    r = client.post(f"{API}/incidents", json={"title": "Leak", "description": "d", "severity": "high"}, headers=in_shared)
    assert r.status_code == 201, r.text
    incident_id = r.json()["id"]
    tara, sam = _user(db, TARA), _user(db, SAM)
    db.add_all([
        IncidentEvent(organization_id=shared, incident_id=uuid.UUID(incident_id), actor_id=sam.id, action="assigned",
                      details=f"Tara Test <{TARA}>"),
        IncidentEvent(organization_id=shared, incident_id=uuid.UUID(incident_id), actor_id=sam.id,
                      action="task_assigned", details="Call them: Tara Test"),
        AuditLog(organization_id=shared, actor_id=sam.id, action="x", details=f"to {TARA}, not xtara@example.com or {TARA}.au"),
        Invitation(organization_id=shared, email=TARA, role=OrgRole.VIEWER, token_hash="t", invited_by=sam.id,
                   expires_at=sam.created_at),
        ScanSchedule(organization_id=shared, asset_id=uuid.UUID(asset_id), target_url="https://example.com",
                     created_by=tara.id, frequency="daily", next_run_at=sam.created_at),
    ])
    db.commit()
    member_id, tara_id = member.id, tara.id
    assert _delete(client, h).status_code == 204
    db.expire_all()
    assert db.get(Organization, own) is None and db.get(OrganizationMember, member_id) is None
    r = client.get(f"{API}/incidents/{incident_id}", headers=boss)
    assert r.status_code == 200 and TARA not in r.text and "Tara Test" not in r.text and "Deleted user" in r.text
    details = [e.details for e in db.query(IncidentEvent).filter(IncidentEvent.organization_id == shared)]
    assert "Deleted user" in details and "Call them: Deleted user" in details
    assert db.query(AuditLog).filter(AuditLog.action == "x").one().details == (
        "to Deleted user, not xtara@example.com or tara@example.com.au")
    assert db.query(Invitation).count() == 0
    schedule = db.query(ScanSchedule).one()
    assert schedule.enabled is False and "Turn it on again" in schedule.last_error
    assert db.query(AuditLog).filter(AuditLog.organization_id == shared, AuditLog.actor_id == tara_id,
                                     AuditLog.action == "member.deleted_account").count() == 1


def test_the_custody_log_stays_valid(client, db):
    h = _signup(client)
    boss = _signup(client, SAM, "Sam")
    shared = _org_of(db, SAM)
    _join(db, TARA, shared)
    in_shared = {**h, "X-Organization-Id": str(shared)}
    r = client.post(f"{API}/forensics/cases", json={"title": "Case", "description": ""}, headers=in_shared)
    assert r.status_code == 201, r.text
    assert _delete(client, h).status_code == 204
    from app.models.forensics import ForensicCase
    from app.services import custody_log

    db.expire_all()
    check = custody_log.verify(db, db.query(ForensicCase).one())
    assert check["ok"] and check["entries"] >= 1
    assert client.get(f"{API}/forensics/cases/{r.json()['id']}", headers=boss).status_code == 200


def test_own_cases_go_with_the_organization_but_the_log_stays_locked(client, db):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    h, boss = _signup(client), _signup(client, SAM, "Sam")
    for headers in (h, boss):
        assert client.post(f"{API}/forensics/cases", json={"title": "Case", "description": ""}, headers=headers).status_code == 201
    assert client.get(f"{API}/auth/account/deletion", headers=h).json()["forensic_cases_deleted"] == 1
    assert _delete(client, h).status_code == 204
    assert db.execute(text("SELECT count(*) FROM forensic_cases")).scalar() == 1
    entry = db.query(AuditLog).filter(AuditLog.action == "account.deleted").one()
    assert entry.organization_id is None and entry.details == "1 organization(s) deleted, with 1 forensic case(s)"
    for sql in ("DELETE FROM forensic_custody_log", "UPDATE forensic_custody_log SET actor = 'x'"):
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text(sql))
        db.rollback()


def test_platform_admins(client, db):
    h = _signup(client)
    root = _signup(client, SAM, "Sam")
    db.query(User).update({"role": UserRole.ADMIN})
    db.commit()
    assert _delete(client, h).status_code == 204
    assert [u["email"] for u in client.get(f"{API}/admin/users", headers=root).json()] == [SAM]
    gone = db.query(User).filter(User.deleted_at.is_not(None)).one()
    assert client.patch(f"{API}/admin/users/{gone.id}", json={"is_active": True}, headers=root).status_code == 404
    assert client.post(f"{API}/admin/users/{gone.id}/two-factor/reset", headers=root).status_code == 404
    assert client.get(f"{API}/auth/account/deletion", headers=root).json()["last_platform_admin"] is True
    r = _delete(client, root)
    assert r.status_code == 409 and "administrator" in r.json()["detail"]


def test_a_failure_half_way_changes_nothing(client, db, monkeypatch):
    h = _signup(client)

    def broken(*args, **kwargs):
        raise RuntimeError("database problem")

    monkeypatch.setattr(account_deletion, "hash_password", broken)
    with pytest.raises(RuntimeError):
        _delete(client, h)
    db.expire_all()
    assert _user(db, TARA).deleted_at is None and db.query(Organization).count() == 1
    assert client.get(f"{API}/auth/me", headers=h).status_code == 200
