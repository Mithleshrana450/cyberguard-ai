"""Phase 3.3b: onboarding status, plans and usage limits, teams."""

from unittest.mock import patch

from app.models.organization import Organization
from app.models.scan import Scan
from app.models.user import User, UserRole
from tests.conftest import TestingSessionLocal, make_verified_asset, scan_body, set_org_role

PASSWORD = "StrongPass123"


def _signup(client, email, org_name=None):
    body = {"email": email, "password": PASSWORD, "full_name": email.split("@")[0].title()}
    if org_name:
        body["organization_name"] = org_name
    client.post("/api/v1/auth/register", json=body)
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _org_id(client, h):
    return client.get("/api/v1/organizations/current", headers=h).json()["organization"]["id"]


def _set_plan(org_id, plan):
    db = TestingSessionLocal()
    db.query(Organization).filter(Organization.id == __import__("uuid").UUID(org_id)).update({"plan": plan})
    db.commit()
    db.close()


def _usage(client, h):
    r = client.get("/api/v1/organizations/current/usage", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------------------
# usage & plans
# --------------------------------------------------------------------------

def test_usage_reports_real_counts(client):
    h = _signup(client, "owner@plan.example.com")
    u = _usage(client, h)
    assert u["plan"] == {"code": "free", "name": "Free"}
    assert u["limits"] == {"scans_per_month": 30, "assets": 25, "seats": 5, "teams": 3, "schedules": 3,
                           "siem_events_per_day": 10_000, "siem_retention_days": 7, "ingest_keys": 3,
                           "iocs": 1_000, "devices": 10, "monitors": 20,
                           "network_retention_days": 7, "telemetry_sources": 2, "open_cases": 3}
    assert u["usage"]["assets"] == 0 and u["usage"]["seats"] == 1 and u["usage"]["scans_this_month"] == 0

    client.post("/api/v1/assets", json={"asset_type": "domain", "identifier": "example.com"}, headers=h)
    client.post("/api/v1/organizations/current/invitations", json={"email": "x@plan.example.com"}, headers=h)
    u = _usage(client, h)
    assert u["usage"]["assets"] == 1
    assert u["usage"]["seats"] == 2 and u["usage"]["pending_invitations"] == 1


def test_viewer_can_read_usage(client):
    h = _signup(client, "v@plan.example.com")
    set_org_role("v@plan.example.com", "viewer")
    assert client.get("/api/v1/organizations/current/usage", headers=h).status_code == 200
    assert client.get("/api/v1/organizations/current/onboarding", headers=h).json()["can_manage"] is False


def test_asset_limit_enforced_including_csv(client):
    h = _signup(client, "a@plan.example.com")
    org = _org_id(client, h)
    csv_rows = "asset_type,identifier\n" + "".join(f"domain,h{i}.example.com\n" for i in range(24)) + "domain,bad host\n"
    r = client.post("/api/v1/assets/import", files={"file": ("a.csv", csv_rows.encode(), "text/csv")}, headers=h)
    assert r.status_code == 200 and r.json()["created"] == 24  # invalid row does not count against the limit

    assert client.post("/api/v1/assets", json={"asset_type": "domain", "identifier": "last.example.com"},
                       headers=h).status_code == 201
    r = client.post("/api/v1/assets", json={"asset_type": "domain", "identifier": "over.example.com"}, headers=h)
    assert r.status_code == 402 and "Free plan allows 25 assets" in r.json()["detail"]
    r = client.post("/api/v1/assets/import?dry_run=true",
                    files={"file": ("b.csv", b"asset_type,identifier\ndomain,z.example.com\n", "text/csv")}, headers=h)
    assert r.status_code == 402

    _set_plan(org, "pro")
    assert client.post("/api/v1/assets", json={"asset_type": "domain", "identifier": "over.example.com"},
                       headers=h).status_code == 201


@patch("app.services.scanner_service.check_tls_certificate", return_value=[])
@patch("app.services.scanner_service.requests.get")
def test_monthly_scan_limit(mock_get, _tls, client):
    from unittest.mock import MagicMock

    resp = MagicMock(status_code=200, headers={}, text="")
    mock_get.return_value = resp
    h = _signup(client, "s@plan.example.com")
    org = _org_id(client, h)
    asset = make_verified_asset(client, h)

    db = TestingSessionLocal()
    uid = db.query(User).filter(User.email == "s@plan.example.com").first().id
    import uuid as _u
    for _ in range(30):
        db.add(Scan(user_id=uid, organization_id=_u.UUID(org), target_url="https://example.com", status="completed"))
    db.commit()
    db.close()

    r = client.post("/api/v1/scanner/scans", json=scan_body("https://example.com", asset), headers=h)
    assert r.status_code == 402 and "30 scans this month" in r.json()["detail"]
    mock_get.assert_not_called()

    _set_plan(org, "enterprise")
    r = client.post("/api/v1/scanner/scans", json=scan_body("https://example.com", asset), headers=h)
    assert r.status_code == 201
    assert _usage(client, h)["limits"]["scans_per_month"] is None


def test_seat_limit_on_invitations_and_reactivation(client):
    h = _signup(client, "o@seat.example.com")
    for i in range(4):
        r = client.post("/api/v1/organizations/current/invitations", json={"email": f"p{i}@seat.example.com"},
                        headers=h)
        assert r.status_code == 201, r.text
    r = client.post("/api/v1/organizations/current/invitations", json={"email": "p9@seat.example.com"}, headers=h)
    assert r.status_code == 402 and "seats" in r.json()["detail"]
    # Re-inviting an address that already has a pending invitation does not need a new seat.
    assert client.post("/api/v1/organizations/current/invitations", json={"email": "p0@seat.example.com"},
                       headers=h).status_code == 201

    # Revoking frees a seat.
    invs = client.get("/api/v1/organizations/current/invitations", headers=h).json()
    pending = [i for i in invs if i["status"] == "pending"]
    client.delete(f"/api/v1/organizations/current/invitations/{pending[0]['id']}", headers=h)
    assert client.post("/api/v1/organizations/current/invitations", json={"email": "p9@seat.example.com"},
                       headers=h).status_code == 201


def test_accepting_invitation_respects_seats(client):
    h = _signup(client, "own@acc.example.com")
    inv = client.post("/api/v1/organizations/current/invitations", json={"email": "j@acc.example.com"},
                      headers=h).json()
    token = inv["invite_url"].split("invite=")[1]
    org = _org_id(client, h)
    # Simulate a downgrade below current usage: free allows 5, so fill 5 active seats directly.
    from app.models.organization import OrganizationMember, OrgRole
    import uuid as _u

    db = TestingSessionLocal()
    for i in range(4):
        u = User(email=f"filler{i}@acc.example.com", hashed_password="x", full_name="F", is_verified=True)
        db.add(u)
        db.flush()
        db.add(OrganizationMember(organization_id=_u.UUID(org), user_id=u.id, role=OrgRole.VIEWER))
    db.commit()
    db.close()

    j = _signup(client, "j@acc.example.com")
    r = client.post("/api/v1/organizations/invitations/accept", json={"token": token}, headers=j)
    assert r.status_code == 402


# --------------------------------------------------------------------------
# admin plan assignment
# --------------------------------------------------------------------------

def test_only_platform_admin_assigns_plans(client):
    h = _signup(client, "own@admin.example.com")
    org = _org_id(client, h)
    assert client.put(f"/api/v1/admin/organizations/{org}/plan", json={"plan": "enterprise"},
                      headers=h).status_code == 403
    # an org owner cannot upgrade their own plan through the org settings either
    client.patch("/api/v1/organizations/current", json={"plan": "enterprise"}, headers=h)
    assert _usage(client, h)["plan"]["code"] == "free"

    db = TestingSessionLocal()
    db.query(User).filter(User.email == "own@admin.example.com").update({"role": UserRole.ADMIN})
    db.commit()
    db.close()
    assert client.put(f"/api/v1/admin/organizations/{org}/plan", json={"plan": "bogus"}, headers=h).status_code == 422
    r = client.put(f"/api/v1/admin/organizations/{org}/plan", json={"plan": "pro"}, headers=h)
    assert r.status_code == 200 and r.json()["plan"] == "pro"
    assert any(o["id"] == org for o in client.get("/api/v1/admin/organizations", headers=h).json())
    logs = client.get("/api/v1/organizations/current/audit-logs", headers=h).json()
    assert any(log["action"] == "org.plan_changed" for log in logs)


def test_unknown_plan_code_falls_back_to_free(client):
    h = _signup(client, "u@fallback.example.com")
    _set_plan(_org_id(client, h), "legacy-unlimited")
    assert _usage(client, h)["plan"]["code"] == "free"


# --------------------------------------------------------------------------
# onboarding
# --------------------------------------------------------------------------

def test_onboarding_status_tracks_real_progress(client):
    h = _signup(client, "own@onb.example.com")
    s = client.get("/api/v1/organizations/current/onboarding", headers=h).json()
    assert s["completed"] is False and s["can_manage"] is True and s["done"] == 0 and s["total"] == 6

    assert client.patch("/api/v1/organizations/current",
                        json={"industry": "Retail", "company_size": "11-50", "country": "India",
                              "website": "furniture.example.com/"}, headers=h).json()["website"] == \
        "https://furniture.example.com"
    client.post("/api/v1/organizations/current/departments", json={"name": "IT"}, headers=h)
    make_verified_asset(client, h)
    client.post("/api/v1/organizations/current/invitations", json={"email": "t@onb.example.com"}, headers=h)

    steps = client.get("/api/v1/organizations/current/onboarding", headers=h).json()["steps"]
    assert steps == {"profile": True, "department": True, "asset": True, "verified_asset": True,
                     "scan": False, "team_invited": True}

    assert client.patch("/api/v1/organizations/current", json={"onboarding_completed": True},
                        headers=h).json()["onboarding_completed"] is True
    assert client.get("/api/v1/organizations/current/onboarding", headers=h).json()["completed"] is True


def test_profile_validation(client):
    h = _signup(client, "own@val.example.com")
    assert client.patch("/api/v1/organizations/current", json={"company_size": "huge"}, headers=h).status_code == 422
    assert client.patch("/api/v1/organizations/current", json={"website": "javascript:alert(1)"},
                        headers=h).status_code == 422
    assert client.patch("/api/v1/organizations/current", json={"website": "https://u:p@example.com"},
                        headers=h).status_code == 422
    set_org_role("own@val.example.com", "security_analyst")
    assert client.patch("/api/v1/organizations/current", json={"onboarding_completed": True},
                        headers=h).status_code == 403


# --------------------------------------------------------------------------
# teams
# --------------------------------------------------------------------------

def test_team_crud_membership_and_isolation(client):
    h = _signup(client, "own@team.example.com")
    dept = client.post("/api/v1/organizations/current/departments", json={"name": "SOC"}, headers=h).json()
    me = client.get("/api/v1/organizations/current/members", headers=h).json()[0]

    t = client.post("/api/v1/organizations/current/teams",
                    json={"name": "Blue Team", "department_id": dept["id"]}, headers=h)
    assert t.status_code == 201, t.text
    team = t.json()
    assert client.post("/api/v1/organizations/current/teams", json={"name": "blue team"}, headers=h).status_code == 409

    r = client.post(f"/api/v1/organizations/current/teams/{team['id']}/members", json={"member_id": me["id"]},
                    headers=h)
    assert r.status_code == 200 and r.json()["member_ids"] == [me["id"]]
    r = client.patch(f"/api/v1/organizations/current/teams/{team['id']}",
                     json={"name": "Blue Team 1", "clear_department": True}, headers=h).json()
    assert r["name"] == "Blue Team 1" and r["department_id"] is None

    other = _signup(client, "own@other-team.example.com")
    other_dept = client.post("/api/v1/organizations/current/departments", json={"name": "X"}, headers=other).json()
    other_me = client.get("/api/v1/organizations/current/members", headers=other).json()[0]
    assert client.get("/api/v1/organizations/current/teams", headers=other).json() == []
    assert client.patch(f"/api/v1/organizations/current/teams/{team['id']}", json={"name": "pwn"},
                        headers=other).status_code == 404
    assert client.delete(f"/api/v1/organizations/current/teams/{team['id']}", headers=other).status_code == 404
    # cannot add another org's member, or link another org's department
    assert client.post(f"/api/v1/organizations/current/teams/{team['id']}/members",
                       json={"member_id": other_me["id"]}, headers=h).status_code == 404
    assert client.post("/api/v1/organizations/current/teams",
                       json={"name": "Red", "department_id": other_dept["id"]}, headers=h).status_code == 400

    assert client.delete(f"/api/v1/organizations/current/teams/{team['id']}/members/{me['id']}",
                         headers=h).status_code == 204
    assert client.delete(f"/api/v1/organizations/current/teams/{team['id']}", headers=h).status_code == 204
    events = [log["action"] for log in client.get("/api/v1/organizations/current/audit-logs", headers=h).json()]
    assert {"team.created", "team.member_added", "team.member_removed", "team.deleted"} <= set(events)


def test_team_limit_and_permissions(client):
    h = _signup(client, "own@tl.example.com")
    for name in ("A", "B", "C"):
        assert client.post("/api/v1/organizations/current/teams", json={"name": name}, headers=h).status_code == 201
    r = client.post("/api/v1/organizations/current/teams", json={"name": "D"}, headers=h)
    assert r.status_code == 402 and "3 teams" in r.json()["detail"]

    set_org_role("own@tl.example.com", "security_analyst")  # members:read only
    assert client.get("/api/v1/organizations/current/teams", headers=h).status_code == 200
    assert client.post("/api/v1/organizations/current/teams", json={"name": "E"}, headers=h).status_code == 403
    set_org_role("own@tl.example.com", "viewer")  # no members:read
    assert client.get("/api/v1/organizations/current/teams", headers=h).status_code == 403
