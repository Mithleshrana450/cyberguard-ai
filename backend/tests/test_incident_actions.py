"""Phase 4.9b: response actions run only after approval."""

import uuid

import pytest

from app.models.admin import AuditLog
from app.models.incident import IncidentAction
from app.models.organization import MemberStatus, OrganizationMember, OrgRole
from app.models.threat_intel import Ioc, Verdict
from tests.conftest import TestingSessionLocal
from tests.test_forensic_cases import _join
from tests.test_incident_response import CLOSE, INC, _actions, _new, _set
from tests.test_network_monitoring import API, _collector, _signup


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


@pytest.fixture
def team(client):
    people = {"owner": (_signup(client, "ra-owner@example.com"), None)}
    for name, role in (("ana", "security_analyst"), ("ben", "incident_responder"), ("mgr", "soc_manager"),
                       ("adm", "admin"), ("aud", "auditor"), ("vic", "viewer"), ("vul", "vulnerability_manager")):
        people[name] = _join(client, "ra-owner@example.com", f"ra-{name}@example.com", role)
    return people


def _ask(client, h, inc, kind, expect=201, reason="Attacker uses it", **kw):
    r = client.post(f"{INC}/{inc['id']}/actions", json={"kind": kind, "reason": reason, **kw}, headers=h)
    assert r.status_code == expect, r.text
    return r.json()["actions"][0] if expect == 201 else r.json()["detail"]


def _do(client, h, inc, action, what, expect=200, **body):
    r = client.post(f"{INC}/{inc['id']}/actions/{action['id']}/{what}", json=body, headers=h)
    assert r.status_code == expect, r.text
    if expect != 200:
        return r.json()["detail"]
    return next(a for a in r.json()["actions"] if a["id"] == action["id"])


def _member_id(db, org_id, user_id):
    return str(db.query(OrganizationMember.id).filter_by(organization_id=uuid.UUID(org_id),
                                                         user_id=uuid.UUID(user_id)).scalar())


def test_revoke_device_runs_only_after_a_second_person_approves(client, team, db):
    ana, mgr = team["ana"][0], team["mgr"][0]
    dev_id, agent = _collector(client, team["owner"][0], enable=False)
    beat = lambda: client.post(f"{API}/endpoints/agent/heartbeat", json={}, headers=agent).status_code  # noqa: E731
    before = beat()
    assert before != 401
    inc = _new(client, ana)
    assert [o["id"] for o in client.get(f"{INC}/action-options", params={"kind": "revoke_device"},
                                        headers=ana).json()] == [dev_id]
    a = _ask(client, ana, inc, "revoke_device", target_id=dev_id)
    assert a["status"] == "pending" and a["target"] == "collector-01" and a["can_withdraw"] and not a["can_approve"]
    assert beat() == before
    _ask(client, ana, inc, "revoke_device", expect=409, target_id=dev_id)
    _do(client, ana, inc, a, "approve", expect=403)  # analysts never approve
    seen = client.get(f"{INC}/{inc['id']}", headers=mgr).json()
    assert seen["actions"][0]["can_approve"] and seen["awaiting_approval"]
    assert len(client.get(INC, params={"awaiting_approval": True}, headers=mgr).json()) == 1
    done = _do(client, mgr, inc, a, "approve")
    assert done["status"] == "done" and done["decided_by"]["email"] == "ra-mgr@example.com" and done["result"]
    assert beat() == 401
    _do(client, mgr, inc, a, "approve", expect=409)
    logs = {x.action: x for x in db.query(AuditLog)}
    assert {"incident.action_requested", "incident.action_done", "endpoint.device_revoked"} <= set(logs)
    assert client.get(INC, params={"awaiting_approval": True}, headers=mgr).json() == []
    _ask(client, ana, inc, "revoke_device", expect=404, target_id=dev_id)  # already revoked


def test_nobody_approves_their_own_request_until_the_owner_turns_the_rule_off(client, team, db):
    owner, mgr, adm = team["owner"][0], team["mgr"][0], team["adm"][0]
    inc = _new(client, mgr)
    a = _ask(client, mgr, inc, "add_indicator", target="hxxp://evil[.]example/a")
    assert a["target"] == "http://evil.example/a"
    assert "Another person" in _do(client, mgr, inc, a, "approve", expect=403)
    org = f"{API}/organizations/current"
    assert client.patch(org, json={"two_person_actions": False}, headers=adm).status_code == 403
    assert client.patch(org, json={"two_person_actions": False}, headers=mgr).status_code == 403
    assert client.get(org, headers=owner).json()["organization"]["two_person_actions"] is True
    assert client.patch(org, json={"two_person_actions": False}, headers=owner).json()["two_person_actions"] is False
    assert db.query(AuditLog).filter(AuditLog.details.contains("two-person rule")).count() == 1
    assert _do(client, mgr, inc, a, "approve")["status"] == "done"
    got = client.get(f"{INC}/{inc['id']}", headers=mgr).json()
    assert "two-person rule is off" in got["timeline"][0]["text"]
    ioc = db.query(Ioc).one()
    assert ioc.value == "http://evil.example/a" and ioc.verdict == Verdict.MALICIOUS


def test_existing_indicator_becomes_malicious(client, team, db):
    owner, ana = team["owner"][0], team["ana"][0]
    client.post(f"{API}/threat-intel/iocs", json={"value": "203.0.113.9", "verdict": "clean"}, headers=ana)
    assert db.query(Ioc).one().verdict == Verdict.CLEAN
    inc = _new(client, ana)
    _ask(client, ana, inc, "add_indicator", expect=422, target="not an indicator")
    a = _ask(client, ana, inc, "add_indicator", target="203.0.113.9")
    _do(client, owner, inc, a, "approve")
    db.expire_all()
    assert db.query(Ioc).one().verdict == Verdict.MALICIOUS


def test_suspend_member_needs_a_role_that_manages_members(client, team, db):
    ana, mgr, adm, owner = team["ana"][0], team["mgr"][0], team["adm"][0], team["owner"][0]
    org = ana["X-Organization-Id"]
    inc = _new(client, ana)
    ben = _member_id(db, org, team["ben"][1])
    a = _ask(client, ana, inc, "suspend_member", target_id=ben)
    assert "cannot make this change" in _do(client, mgr, inc, a, "approve", expect=403)
    seen = client.get(f"{INC}/{inc['id']}", headers=mgr).json()["actions"][0]
    assert not seen["can_approve"] and seen["can_reject"]
    _do(client, adm, inc, a, "approve")
    assert client.get(INC, headers=team["ben"][0]).status_code == 403

    # The usual safeguards apply: an admin cannot suspend the owner, and the last owner stays.
    owner_member = str(db.query(OrganizationMember.id).filter_by(organization_id=uuid.UUID(org),
                                                                 role=OrgRole.OWNER).scalar())
    b = _ask(client, ana, inc, "suspend_member", target_id=owner_member)
    _do(client, adm, inc, b, "approve", expect=403)
    _do(client, owner, inc, b, "approve", expect=400)
    db.expire_all()
    assert db.get(OrganizationMember, uuid.UUID(owner_member)).status == MemberStatus.ACTIVE
    got = client.get(f"{INC}/{inc['id']}", headers=ana).json()
    assert got["actions"][0]["status"] == "pending" and got["actions"][0]["decided_by"] is None
    assert _actions(got)[:2] == ["action_failed", "action_failed"]


def test_revoke_key(client, team):
    owner, mgr, ana = team["owner"][0], team["mgr"][0], team["ana"][0]
    key = client.post(f"{API}/siem/sources", json={"name": "fw"}, headers=owner).json()
    inc = _new(client, ana)
    # Analysts cannot list keys, so they cannot ask for this one.
    assert client.get(f"{INC}/action-options", params={"kind": "revoke_key"}, headers=ana).status_code == 403
    _ask(client, ana, inc, "revoke_key", expect=403, target_id=key["id"])
    a = _ask(client, mgr, inc, "revoke_key", target_id=key["id"])
    hidden = client.get(f"{INC}/{inc['id']}", headers=ana)
    assert hidden.json()["actions"][0]["target"] is None and '"fw"' not in hidden.text
    _do(client, owner, inc, a, "approve")
    assert client.get(f"{API}/siem/sources", headers=owner).json()[0]["revoked_at"]


def test_manual_action_is_recorded_not_run(client, team):
    ana, mgr = team["ana"][0], team["mgr"][0]
    inc = _new(client, ana)
    _ask(client, ana, inc, "firewall_block", expect=422)
    a = _ask(client, ana, inc, "firewall_block", target="Block 198.51.100.7 on the edge firewall")
    assert a["manual"]
    _do(client, ana, inc, a, "finish", expect=409, done=True, note="x")
    a = _do(client, mgr, inc, a, "approve")
    assert a["status"] == "approved" and a["finished_at"] is None
    _set(client, ana, inc, status="resolved")
    r = client.post(f"{INC}/{inc['id']}/close", json=CLOSE, headers=ana)
    assert r.status_code == 409 and "response action" in r.json()["detail"]
    done = _do(client, ana, inc, a, "finish", done=True, note="Rule 14 added")
    assert done["status"] == "done" and done["result"] == "Rule 14 added"
    b = _do(client, mgr, inc, _ask(client, ana, inc, "isolate_device", target="LT-14"), "approve")
    assert _do(client, ana, inc, b, "finish", done=False, note="Already off")["status"] == "cancelled"
    assert client.post(f"{INC}/{inc['id']}/close", json=CLOSE, headers=ana).json()["status"] == "closed"
    _ask(client, ana, inc, "other", expect=409, target="Too late")


def test_reject_withdraw_and_close_request(client, team):
    ana, mgr, owner = team["ana"][0], team["mgr"][0], team["owner"][0]
    inc = _new(client, ana, "critical")
    a = _ask(client, ana, inc, "reset_password", target="jane")
    _do(client, team["ben"][0], inc, a, "withdraw", expect=403)
    _do(client, mgr, inc, a, "reject", expect=422, reason=" ")
    assert _do(client, mgr, inc, a, "reject", reason="Not affected")["result"] == "Not affected"
    _do(client, mgr, inc, a, "approve", expect=409)
    b = _ask(client, ana, inc, "reset_password", target="jane")
    assert _do(client, ana, inc, b, "withdraw")["status"] == "cancelled"
    # A new action withdraws a waiting request to close.
    _set(client, ana, inc, status="resolved")
    assert client.post(f"{INC}/{inc['id']}/close", json=CLOSE, headers=mgr).json()["pending_close"]
    _ask(client, ana, inc, "other", target="x")
    assert client.get(f"{INC}/{inc['id']}", headers=owner).json()["pending_close"] is None


def test_roles_and_hidden_targets(client, team):
    owner, ana = team["owner"][0], team["ana"][0]
    dev_id, _ = _collector(client, owner, host="secret-host", enable=False)
    inc = _new(client, ana)
    a = _ask(client, ana, inc, "revoke_device", target_id=dev_id)
    for who in ("vic", "aud", "vul"):
        h = team[who][0]
        _ask(client, h, inc, "other", expect=403, target="x")
        for what in ("approve", "reject", "withdraw", "finish"):
            _do(client, h, inc, a, what, expect=403, reason="x", done=True, note="x")
    for who, visible in (("vic", False), ("vul", False), ("aud", True)):
        r = client.get(f"{INC}/{inc['id']}", headers=team[who][0])
        assert ("secret-host" in r.text) is visible, who
    pdf = client.get(f"{INC}/{inc['id']}/report.pdf", headers=ana)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_other_organizations(client, team, db):
    owner, ana = team["owner"][0], team["ana"][0]
    other = _signup(client, "ra-other@example.com")
    inc = _new(client, ana)
    a = _ask(client, ana, inc, "other", target="x")
    mine = _new(client, other)
    _ask(client, other, inc, "other", expect=404, target="x")
    for what in ("approve", "reject", "withdraw", "finish"):
        for target in (inc, mine):
            _do(client, other, target, a, what, expect=404, reason="x", done=True, note="x")
    dev_id, _ = _collector(client, owner, enable=False)
    member = _member_id(db, ana["X-Organization-Id"], team["ben"][1])
    _ask(client, other, mine, "revoke_device", expect=404, target_id=dev_id)
    _ask(client, other, mine, "suspend_member", expect=404, target_id=member)
    assert client.get(f"{INC}/action-options", params={"kind": "revoke_device"}, headers=other).json() == []
    db.expire_all()
    assert db.query(IncidentAction).one().status.value == "pending"
