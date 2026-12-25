"""
Phase 3.1: multi-tenancy, organization RBAC, invitations, cross-tenant isolation.

The isolation tests seed one record of EVERY tenant-owned type into
organization A, then confirm a member of organization B cannot list, fetch,
modify, report on or ask the AI about any of it - by any route, with or
without a forged X-Organization-Id header.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core import permissions as P
from app.models.asset import Asset, AssetType
from app.models.forensics import ForensicsRecord
from app.models.incident import Incident, IncidentSeverity
from app.models.network import NetworkScan, NetworkScanStatus
from app.models.organization import Invitation, Organization, OrganizationMember, OrgRole
from app.models.phishing import AnalysisType, PhishingAnalysis, RiskLevel
from app.models.scan import FindingSeverity, Scan, ScanStatus
from app.models.security_event import AlertSeverity, AlertType, SecurityAlert
from app.models.siem import SiemAlert
from app.models.threat_intel import LookupType, ThreatLookup, Verdict
from app.models.user import User, UserRole
from app.models.vulnerability import Vulnerability
from tests.conftest import TestingSessionLocal, set_org_role

PASSWORD = "StrongPass123"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _signup(client, email, full_name="Test User", org_name=None):
    body = {"email": email, "password": PASSWORD, "full_name": full_name}
    if org_name:
        body["organization_name"] = org_name
    assert client.post("/api/v1/auth/register", json=body).status_code in (200, 201)
    tokens = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _org_id_of(email) -> uuid.UUID:
    db = TestingSessionLocal()
    try:
        uid = db.query(User).filter(User.email == email).first().id
        return (
            db.query(OrganizationMember)
            .filter(OrganizationMember.user_id == uid)
            .order_by(OrganizationMember.created_at)
            .first()
            .organization_id
        )
    finally:
        db.close()


def _user_id(email) -> uuid.UUID:
    db = TestingSessionLocal()
    try:
        return db.query(User).filter(User.email == email).first().id
    finally:
        db.close()


def _with_org(headers, org_id):
    return {**headers, "X-Organization-Id": str(org_id)}


def _seed_everything(email) -> dict:
    """One record of each tenant-owned type in the user's organization."""
    uid, org = _user_id(email), _org_id_of(email)
    now = datetime.now(timezone.utc)
    asset = Asset(id=uuid.uuid4(), organization_id=org, name="SECRET-A site", asset_type=AssetType.DOMAIN,
                  identifier="secret-a.example")
    rows = {
        "asset": asset,
        "vulnerability": Vulnerability(organization_id=org, fingerprint="f" * 64, title="SECRET-A weakness",
                                       severity=FindingSeverity.CRITICAL),
        "siem_alert": SiemAlert(organization_id=org, rule_id="r", title="SECRET-A detection", severity="critical",
                                dedup_key="d"),
        "scan": Scan(user_id=uid, organization_id=org, target_url="https://secret-a.example", asset_id=asset.id,
                     status=ScanStatus.COMPLETED, security_score=42, completed_at=now),
        "lookup": ThreatLookup(user_id=uid, organization_id=org, lookup_type=LookupType.DOMAIN,
                               query_value="secret-a.example", verdict=Verdict.MALICIOUS, summary="SECRET-A"),
        "forensics": ForensicsRecord(user_id=uid, organization_id=org, filename="secret-a.pdf", file_size_bytes=1,
                                     mime_type="application/pdf", md5_hash="0" * 32, sha1_hash="0" * 40,
                                     sha256_hash="a" * 64),
        "phishing": PhishingAnalysis(user_id=uid, organization_id=org, analysis_type=AnalysisType.URL,
                                     input_preview="https://secret-a.example/login", risk_score=90,
                                     risk_level=RiskLevel.CRITICAL, findings_json="[]"),
        "network": NetworkScan(user_id=uid, organization_id=org, target_range="10.9.9.0/28",
                              status=NetworkScanStatus.COMPLETED),
        "incident": Incident(created_by=uid, organization_id=org, title="SECRET-A incident",
                             description="d", severity=IncidentSeverity.HIGH),
        "alert": SecurityAlert(alert_type=AlertType.BRUTE_FORCE_LOGIN, severity=AlertSeverity.CRITICAL,
                               title="SECRET-A alert", description="d", source_ip="1.2.3.4", organization_id=org),
    }
    db = TestingSessionLocal()
    try:
        for r in rows.values():
            db.add(r)
        db.commit()
        return {k: str(v.id) for k, v in rows.items()}
    finally:
        db.close()


@pytest.fixture
def two_orgs(client):
    a = _signup(client, "alice@a-corp.com", "Alice", "A Corp")
    b = _signup(client, "bob@b-corp.com", "Bob", "B Corp")
    ids = _seed_everything("alice@a-corp.com")
    return {"a": a, "b": b, "ids": ids, "org_a": _org_id_of("alice@a-corp.com"), "org_b": _org_id_of("bob@b-corp.com")}


# --------------------------------------------------------------------------
# organizations & context
# --------------------------------------------------------------------------

def test_registration_creates_owned_organization(client):
    h = _signup(client, "founder@acme.com", "Fran", "Acme Security")
    orgs = client.get("/api/v1/organizations", headers=h).json()
    assert len(orgs) == 1
    assert orgs[0]["organization"]["name"] == "Acme Security"
    assert orgs[0]["role"] == "owner"
    assert set(orgs[0]["permissions"]) == set(P.ALL_PERMISSIONS)

    cur = client.get("/api/v1/organizations/current", headers=h).json()
    assert cur["organization"]["id"] == orgs[0]["organization"]["id"]
    assert cur["via_platform_admin"] is False


def test_default_org_name_when_not_given(client):
    h = _signup(client, "solo@x.com", "Sam Solo")
    assert client.get("/api/v1/organizations/current", headers=h).json()["organization"]["name"] == (
        "Sam Solo's Organization"
    )


def test_forged_organization_header_is_rejected(two_orgs, client):
    r = client.get("/api/v1/incidents", headers=_with_org(two_orgs["b"], two_orgs["org_a"]))
    assert r.status_code == 403
    # Unknown org gets the SAME answer (no existence oracle)
    r2 = client.get("/api/v1/incidents", headers=_with_org(two_orgs["b"], uuid.uuid4()))
    assert r2.status_code == 403 and r2.json() == r.json()
    assert client.get("/api/v1/incidents", headers={**two_orgs["b"], "X-Organization-Id": "nope"}).status_code == 400


def test_user_can_create_and_switch_between_organizations(client):
    h = _signup(client, "multi@x.com")
    second = client.post("/api/v1/organizations", json={"name": "Second Org"}, headers=h)
    assert second.status_code == 201
    second_id = second.json()["id"]
    assert len(client.get("/api/v1/organizations", headers=h).json()) == 2

    inc = client.post("/api/v1/incidents", json={"title": "in second", "description": "d", "severity": "low"},
                      headers=_with_org(h, second_id)).json()
    # visible in the second org, invisible in the first (default) org
    assert [i["id"] for i in client.get("/api/v1/incidents", headers=_with_org(h, second_id)).json()] == [inc["id"]]
    assert client.get("/api/v1/incidents", headers=h).json() == []
    assert client.get(f"/api/v1/incidents/{inc['id']}", headers=h).status_code == 404


# --------------------------------------------------------------------------
# cross-tenant isolation: every module
# --------------------------------------------------------------------------

LIST_ROUTES = [
    "/api/v1/scanner/scans",
    "/api/v1/threat-intel/history",
    "/api/v1/forensics/analyses",
    "/api/v1/phishing/history",
    "/api/v1/network/scans",
    "/api/v1/incidents",
    "/api/v1/siem/alerts",
]


@pytest.mark.parametrize("route", LIST_ROUTES)
def test_lists_never_include_other_tenant_records(two_orgs, client, route):
    own = client.get(route, headers=two_orgs["a"])
    assert own.status_code == 200, own.text
    assert len(own.json()) >= 1, f"owner should see seeded record on {route}"

    other = client.get(route, headers=two_orgs["b"])
    assert other.status_code == 200
    assert other.json() == []
    assert "SECRET-A" not in other.text and "secret-a" not in other.text


@pytest.mark.parametrize(
    "key,route",
    [
        ("scan", "/api/v1/scanner/scans/{id}"),
        ("forensics", "/api/v1/forensics/analyses/{id}"),
        ("network", "/api/v1/network/scans/{id}"),
        ("incident", "/api/v1/incidents/{id}"),
    ],
)
def test_fetch_by_id_across_tenants_is_404(two_orgs, client, key, route):
    url = route.format(id=two_orgs["ids"][key])
    assert client.get(url, headers=two_orgs["a"]).status_code == 200
    assert client.get(url, headers=two_orgs["b"]).status_code == 404


def test_cannot_modify_or_annotate_other_tenant_incident(two_orgs, client):
    url = f"/api/v1/incidents/{two_orgs['ids']['incident']}"
    assert client.patch(url, json={"status": "investigating"}, headers=two_orgs["b"]).status_code == 404
    assert client.post(f"{url}/notes", json={"content": "x"}, headers=two_orgs["b"]).status_code == 404


def test_cannot_verify_other_tenant_evidence(two_orgs, client):
    r = client.post(
        f"/api/v1/forensics/analyses/{two_orgs['ids']['forensics']}/verify",
        files={"file": ("x.pdf", b"data", "application/pdf")},
        headers=two_orgs["b"],
    )
    assert r.status_code == 404


def test_dashboard_reports_and_analytics_are_tenant_scoped(two_orgs, client):
    b = two_orgs["b"]
    dash = client.get("/api/v1/dashboard/summary", headers=b)
    assert dash.status_code == 200 and "secret-a" not in dash.text.lower()
    figures = dash.json()
    assert figures["score"]["value"] is None and figures["attention"] == []
    assert all(c == {"now": 0, "before": 0} for c in figures["counts"].values())
    assert all(sum(levels.values()) == 0 for levels in figures["open"].values())
    own = client.get("/api/v1/dashboard/summary", headers=two_orgs["a"]).json()
    assert own["score"]["value"] == 42 and {g["kind"] for g in own["attention"]} == {
        "critical_vulnerabilities", "serious_alerts"}

    summary = client.get("/api/v1/reports/summary", headers=b).json()
    assert summary["total_scans"] == 0 and summary["total_alerts"] == 0 and summary["total_incidents"] == 0
    for kind in ("scans", "alerts", "threat-intel", "phishing", "network", "incidents"):
        csv = client.get(f"/api/v1/reports/csv/{kind}", headers=b).text
        assert "secret-a" not in csv.lower(), kind

    analytics = client.get("/api/v1/analytics/summary", headers=b).json()["executive_summary"]
    assert analytics["total_scans"] == 0 and analytics["total_incidents"] == 0 and analytics["total_users"] == 1

    a_summary = client.get("/api/v1/reports/summary", headers=two_orgs["a"]).json()
    assert a_summary["total_scans"] == 1 and a_summary["total_alerts"] == 1 and a_summary["total_incidents"] == 1


def test_ai_context_contains_only_own_tenant_data(two_orgs):
    from app.core.tenancy import resolve_tenant
    from app.services.assistant_context import gather_user_security_context

    db = TestingSessionLocal()
    try:
        bob = db.query(User).filter(User.email == "bob@b-corp.com").first()
        ctx_b = resolve_tenant(db, bob, None)
        ctx = gather_user_security_context(db, ctx_b)
        assert ctx["score"] is None and ctx["critical_vulnerabilities"] == 0 and ctx["open_incidents"] == 0
        assert ctx["open_siem_alerts"] == 0 and ctx["malicious_threat_lookups"] == 0

        alice = db.query(User).filter(User.email == "alice@a-corp.com").first()
        ctx_a = gather_user_security_context(db, resolve_tenant(db, alice, None))
        assert ctx_a["score"] == 42 and ctx_a["open_siem_alerts"] == 1
    finally:
        db.close()


def test_siem_login_events_only_show_own_members(two_orgs, client):
    events = client.get("/api/v1/siem/events", headers=two_orgs["b"]).json()
    assert events and all(e["email_attempted"] == "bob@b-corp.com" for e in events)


def test_incident_cannot_be_assigned_to_other_tenant_user(two_orgs, client):
    bob_id = str(_user_id("bob@b-corp.com"))
    r = client.patch(f"/api/v1/incidents/{two_orgs['ids']['incident']}", json={"assigned_to": bob_id},
                     headers=two_orgs["a"])
    assert r.status_code == 400


def test_org_audit_log_is_tenant_scoped(two_orgs, client):
    a_logs = client.get("/api/v1/organizations/current/audit-logs", headers=two_orgs["a"]).json()
    b_logs = client.get("/api/v1/organizations/current/audit-logs", headers=two_orgs["b"]).json()
    assert any(l["action"] == "org.created" for l in a_logs)
    a_ids = {l["id"] for l in a_logs}
    assert a_ids.isdisjoint({l["id"] for l in b_logs})


# --------------------------------------------------------------------------
# organization RBAC
# --------------------------------------------------------------------------

def test_permission_matrix_invariants():
    assert P.permissions_for(OrgRole.OWNER) == P.ALL_PERMISSIONS
    assert P.BILLING_MANAGE not in P.permissions_for(OrgRole.ADMIN)
    viewer = P.permissions_for(OrgRole.VIEWER)
    for forbidden in (P.SCANS_RUN, P.SIEM_READ, P.MEMBERS_MANAGE, P.REPORTS_EXPORT, P.AI_USE, P.INCIDENTS_MANAGE):
        assert forbidden not in viewer
    auditor = P.permissions_for(OrgRole.AUDITOR)
    assert P.AUDIT_READ in auditor
    assert not auditor & {P.SCANS_RUN, P.INCIDENTS_MANAGE, P.MEMBERS_MANAGE, P.FORENSICS_WRITE, P.NETWORK_SCAN}
    for role in OrgRole:
        assert P.permissions_for(role) <= P.ALL_PERMISSIONS
    assert not P.can_assign_role(OrgRole.ADMIN, OrgRole.OWNER)
    assert P.can_assign_role(OrgRole.OWNER, OrgRole.OWNER)
    assert not P.can_assign_role(OrgRole.SOC_MANAGER, OrgRole.VIEWER)


@pytest.mark.parametrize(
    "role,method,route,expected",
    [
        ("viewer", "post", "/api/v1/scanner/scans", 403),
        ("viewer", "get", "/api/v1/siem/alerts", 403),
        ("viewer", "get", "/api/v1/organizations/current/members", 403),
        ("viewer", "get", "/api/v1/assistant/history", 403),
        ("viewer", "get", "/api/v1/incidents", 200),
        ("auditor", "get", "/api/v1/organizations/current/audit-logs", 200),
        ("auditor", "post", "/api/v1/scanner/scans", 403),
        ("auditor", "post", "/api/v1/organizations/current/invitations", 403),
        ("security_analyst", "get", "/api/v1/organizations/current/audit-logs", 403),
        ("security_analyst", "get", "/api/v1/siem/alerts", 200),
        ("incident_responder", "post", "/api/v1/network/scan", 403),
        ("vulnerability_manager", "get", "/api/v1/siem/alerts", 403),
    ],
)
def test_role_enforcement(client, role, method, route, expected):
    h = _signup(client, "member@x.com")
    set_org_role("member@x.com", role)
    body = {"target_url": "https://example.com"} if "scanner" in route else {"email": "z@x.com", "role": "viewer"}
    r = getattr(client, method)(route, headers=h, **({"json": body} if method == "post" else {}))
    if expected == 403:
        assert r.status_code == 403, r.text
        assert "lacks the required permission" in r.json()["detail"]
    else:
        assert r.status_code == expected, r.text


def test_platform_admin_can_enter_any_org_flagged(two_orgs, client):
    db = TestingSessionLocal()
    db.query(User).filter(User.email == "bob@b-corp.com").update({"role": UserRole.ADMIN})
    db.commit()
    db.close()
    cur = client.get("/api/v1/organizations/current", headers=_with_org(two_orgs["b"], two_orgs["org_a"])).json()
    assert cur["via_platform_admin"] is True and cur["organization"]["id"] == str(two_orgs["org_a"])


def test_suspended_member_loses_access(client):
    owner = _signup(client, "own@x.com", org_name="Org X")
    org = _org_id_of("own@x.com")
    member = _signup(client, "mem@x.com")
    _join(client, owner, member, "mem@x.com", "security_analyst")
    assert client.get("/api/v1/siem/alerts", headers=_with_org(member, org)).status_code == 200

    mid = _member_id(client, owner, "mem@x.com")
    r = client.patch(f"/api/v1/organizations/current/members/{mid}", json={"status": "suspended"}, headers=owner)
    assert r.status_code == 200
    assert client.get("/api/v1/siem/alerts", headers=_with_org(member, org)).status_code == 403


# --------------------------------------------------------------------------
# members & owner protection
# --------------------------------------------------------------------------

def _invite(client, inviter, email, role):
    r = client.post("/api/v1/organizations/current/invitations", json={"email": email, "role": role},
                    headers=inviter)
    assert r.status_code == 201, r.text
    return r.json()


def _token_from(inv):
    return inv["invite_url"].split("invite=")[1]


def _join(client, owner, member_headers, email, role):
    inv = _invite(client, owner, email, role)
    r = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv)},
                    headers=member_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _member_id(client, headers, email):
    members = client.get("/api/v1/organizations/current/members", headers=headers).json()
    return next(m["id"] for m in members if m["email"] == email)


def test_cannot_demote_or_remove_last_owner(client):
    owner = _signup(client, "lone@x.com")
    mid = _member_id(client, owner, "lone@x.com")
    r = client.patch(f"/api/v1/organizations/current/members/{mid}", json={"role": "admin"}, headers=owner)
    assert r.status_code == 400 and "at least one active owner" in r.json()["detail"]
    assert client.post("/api/v1/organizations/current/leave", headers=owner).status_code == 400


def test_admin_cannot_touch_owner_or_grant_owner(client):
    owner = _signup(client, "boss@x.com", org_name="Boss Org")
    org = _org_id_of("boss@x.com")
    adm = _signup(client, "adm@x.com")
    _join(client, owner, adm, "adm@x.com", "admin")
    adm_org = _with_org(adm, org)

    owner_mid = _member_id(client, owner, "boss@x.com")
    assert client.patch(f"/api/v1/organizations/current/members/{owner_mid}", json={"role": "viewer"},
                        headers=adm_org).status_code == 403
    assert client.delete(f"/api/v1/organizations/current/members/{owner_mid}", headers=adm_org).status_code == 403
    assert client.post("/api/v1/organizations/current/invitations", json={"email": "n@x.com", "role": "owner"},
                       headers=adm_org).status_code == 403
    # admin CAN invite non-owner roles
    assert client.post("/api/v1/organizations/current/invitations", json={"email": "n@x.com", "role": "auditor"},
                       headers=adm_org).status_code == 201


def test_member_ids_from_other_tenant_are_404(two_orgs, client):
    bob_mid = _member_id(client, two_orgs["b"], "bob@b-corp.com")
    r = client.patch(f"/api/v1/organizations/current/members/{bob_mid}", json={"role": "viewer"},
                     headers=two_orgs["a"])
    assert r.status_code == 404
    assert client.delete(f"/api/v1/organizations/current/members/{bob_mid}", headers=two_orgs["a"]).status_code == 404


# --------------------------------------------------------------------------
# invitations
# --------------------------------------------------------------------------

def test_invitation_flow_grants_role_in_inviting_org(client):
    owner = _signup(client, "o@acme.com", org_name="Acme")
    org = _org_id_of("o@acme.com")
    inv = _invite(client, owner, "Newbie@Acme.com", "viewer")
    assert inv["status"] == "pending" and inv["email"] == "newbie@acme.com"
    assert inv["email_sent"] is False  # no email provider in tests -> link shared manually

    newbie = _signup(client, "newbie@acme.com")
    joined = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv)},
                         headers=newbie).json()
    assert joined["role"] == "viewer" and joined["organization"]["name"] == "Acme"

    # now in two orgs: their own + Acme; Acme access requires the header
    assert len(client.get("/api/v1/organizations", headers=newbie).json()) == 2
    nh = _with_org(newbie, org)
    assert client.get("/api/v1/incidents", headers=nh).status_code == 200
    assert client.get("/api/v1/siem/alerts", headers=nh).status_code == 403  # viewer

    # token is single-use
    again = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv)}, headers=newbie)
    assert again.status_code == 400

    listed = client.get("/api/v1/organizations/current/invitations", headers=owner).json()
    assert listed[0]["status"] == "accepted"
    assert "token" not in str(listed) and "invite_url" not in listed[0]


def test_invitation_is_bound_to_email(client):
    owner = _signup(client, "o2@acme.com")
    inv = _invite(client, owner, "intended@acme.com", "admin")
    attacker = _signup(client, "attacker@evil.com")
    r = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv)}, headers=attacker)
    assert r.status_code == 403


def test_revoked_and_expired_invitations_fail(client):
    owner = _signup(client, "o3@acme.com")
    inv = _invite(client, owner, "late@acme.com", "viewer")
    assert client.delete(f"/api/v1/organizations/current/invitations/{inv['id']}", headers=owner).status_code == 200
    late = _signup(client, "late@acme.com")
    r = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv)}, headers=late)
    assert r.status_code == 400

    inv2 = _invite(client, owner, "late@acme.com", "viewer")
    db = TestingSessionLocal()
    db.query(Invitation).filter(Invitation.id == uuid.UUID(inv2["id"])).update(
        {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)}
    )
    db.commit()
    db.close()
    r2 = client.post("/api/v1/organizations/invitations/accept", json={"token": _token_from(inv2)}, headers=late)
    assert r2.status_code == 400
    assert r2.json()["detail"] == r.json()["detail"]  # same generic message


def test_invitation_token_stored_hashed(client):
    owner = _signup(client, "o4@acme.com")
    inv = _invite(client, owner, "h@acme.com", "viewer")
    token = _token_from(inv)
    db = TestingSessionLocal()
    stored = db.query(Invitation).filter(Invitation.id == uuid.UUID(inv["id"])).first().token_hash
    db.close()
    assert token not in stored and len(stored) == 64


def test_cannot_invite_existing_member(client):
    owner = _signup(client, "o5@acme.com")
    r = client.post("/api/v1/organizations/current/invitations", json={"email": "o5@acme.com", "role": "viewer"},
                    headers=owner)
    assert r.status_code == 409


# --------------------------------------------------------------------------
# departments
# --------------------------------------------------------------------------

def test_departments_crud_and_isolation(two_orgs, client):
    a = two_orgs["a"]
    d = client.post("/api/v1/organizations/current/departments", json={"name": "SOC"}, headers=a)
    assert d.status_code == 201
    assert client.post("/api/v1/organizations/current/departments", json={"name": "soc"},
                       headers=a).status_code == 409
    dep_id = d.json()["id"]
    mid = _member_id(client, a, "alice@a-corp.com")
    r = client.patch(f"/api/v1/organizations/current/members/{mid}", json={"department_id": dep_id}, headers=a)
    assert r.json()["department_id"] == dep_id

    b = two_orgs["b"]
    assert client.get("/api/v1/organizations/current/departments", headers=b).json() == []
    assert client.delete(f"/api/v1/organizations/current/departments/{dep_id}", headers=b).status_code == 404
    bob_mid = _member_id(client, b, "bob@b-corp.com")
    assert client.patch(f"/api/v1/organizations/current/members/{bob_mid}", json={"department_id": dep_id},
                        headers=b).status_code == 404

    assert client.delete(f"/api/v1/organizations/current/departments/{dep_id}", headers=a).status_code == 204


# --------------------------------------------------------------------------
# migration backfill
# --------------------------------------------------------------------------

def test_migration_backfills_personal_org_per_user(tmp_path, monkeypatch):
    """Upgrade a DB holding pre-tenancy data and check nothing becomes shared."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    from app.core.config import settings

    db_url = f"sqlite:///{(tmp_path / 'mig.db').as_posix()}"
    monkeypatch.setattr(settings, "DATABASE_URL", db_url)
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "h2a7c1e9d4b3")

    eng = create_engine(db_url)
    u1, u2 = uuid.uuid4().hex, uuid.uuid4().hex
    with eng.begin() as c:
        for uid, email in ((u1, "one@x.com"), (u2, "two@x.com")):
            c.execute(text(
                "INSERT INTO users (id, email, hashed_password, full_name, role, is_active, is_verified, "
                "verification_attempts, reset_attempts) VALUES (:id, :e, 'h', 'N', 'VIEWER', 1, 1, 0, 0)"
            ), {"id": uid, "e": email})
        c.execute(text(
            "INSERT INTO incidents (id, created_by, title, description, status, severity, source_type) "
            "VALUES (:id, :u, 't', 'd', 'OPEN', 'LOW', 'MANUAL')"
        ), {"id": uuid.uuid4().hex, "u": u1})

    command.upgrade(cfg, "head")
    with eng.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM organizations")).scalar() == 2
        roles = c.execute(text("SELECT role FROM organization_members")).scalars().all()
        assert roles == ["owner", "owner"]
        inc_org = c.execute(text("SELECT organization_id FROM incidents")).scalar()
        u1_org = c.execute(text("SELECT organization_id FROM organization_members WHERE user_id = :u"),
                           {"u": u1}).scalar()
        assert inc_org == u1_org

    command.downgrade(cfg, "h2a7c1e9d4b3")
    command.upgrade(cfg, "head")
    eng.dispose()
