"""Phase 5.1: notifications in the app and by email."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from app.core.config import settings
from app.models.endpoint import Device
from app.models.incident import Incident
from app.models.job import Job, JobKind, JobStatus, ScanSchedule, ScheduleFrequency
from app.models.notification import Notification
from app.models.organization import MemberStatus, Organization, OrganizationMember, OrgRole
from app.models.siem import SiemAlert, SiemAlertStatus
from app.models.user import User
from app.services import email_service, endpoint_service, incident_service, job_runner, notifications, schedule_service
from tests.conftest import TestingSessionLocal, make_verified_asset
from tests.test_forensic_cases import _join
from tests.test_incident_response import CLOSE, INC, _new, _set
from tests.test_network_monitoring import API, _collector, _signup
from tests.test_siem_pipeline import _ingest, _key, _ssh_fail

NOTIF = f"{API}/notifications"
CRON = "c" * 32


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


@pytest.fixture
def team(client):
    owner = _signup(client, "nt-owner@example.com")
    people = {"owner": (owner, client.get(f"{API}/auth/me", headers=owner).json()["id"])}
    for name, role in (("ana", "security_analyst"), ("mgr", "soc_manager"), ("adm", "admin"), ("aud", "auditor"),
                       ("vic", "viewer")):
        people[name] = _join(client, "nt-owner@example.com", f"nt-{name}@example.com", role)
    return people


@pytest.fixture
def outbox(monkeypatch):
    """Email is configured; messages land in this list instead of being sent."""
    sent = []
    monkeypatch.setattr(settings, "BREVO_API_KEY", "test")
    monkeypatch.setattr(email_service, "send_notification_email", lambda *a: sent.append(a))
    return sent


def _list(client, who, **params):
    r = client.get(NOTIF, params=params, headers=who[0])
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _titles(client, who):
    return [n["title"] for n in _list(client, who)]


def _org(db):
    owner = db.query(User).filter_by(email="nt-owner@example.com").one()
    return db.query(OrganizationMember.organization_id).filter_by(user_id=owner.id).scalar()


def _alert(db, org_id, severity="high", rule="brute", name="Brute force", demo=False, label="1.2.3.4"):
    alert = SiemAlert(organization_id=org_id, rule_id=rule, title=f"{name}: {label}", severity=severity,
                      status=SiemAlertStatus.NEW, dedup_key=uuid.uuid4().hex, is_demo=demo)
    db.add(alert)
    notifications.alert_raised(db, alert, name)
    return alert


def _due_now(db):
    db.query(Notification).filter(Notification.email_status == "pending").update(
        {"email_next_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
    db.commit()


# --- SIEM alerts ------------------------------------------------------------

def test_alerts_reach_only_people_who_triage_in_this_organization(client, team, db):
    stranger = (_signup(client, "nt-stranger@example.com"), None)
    alert = _alert(db, _org(db))
    db.commit()
    for name in ("owner", "adm", "mgr", "ana"):
        (n,) = _list(client, team[name])
        assert (n["title"], n["page"], n["target_id"], n["severity"]) == (
            "Brute force: 1.2.3.4", "siem", str(alert.id), "high")
    for who in (team["aud"], team["vic"], stranger):
        assert _list(client, who) == []


def test_severity_threshold_demo_data_and_rising_severity(client, team, db):
    org_id = _org(db)
    _alert(db, org_id, "medium")
    _alert(db, org_id, "critical", demo=True)
    db.commit()
    assert _list(client, team["ana"]) == []
    # An alert that rises past the threshold is announced; one that was already above it is not repeated.
    alert = _alert(db, org_id, "critical")
    db.info["notification_alerts"] = []
    notifications.alert_raised(db, alert, "Brute force", "medium")
    db.commit()
    assert len(_list(client, team["ana"])) == 1
    notifications.alert_raised(db, alert, "Brute force", "high")
    db.commit()
    assert _list(client, team["ana"])[0]["count"] == 1

    current = f"{API}/organizations/current"
    assert client.patch(current, json={"notify_min_severity": "low"}, headers=team["ana"][0]).status_code == 403
    assert client.patch(current, json={"notify_min_severity": "loud"}, headers=team["adm"][0]).status_code == 422
    assert client.patch(current, json={"notify_min_severity": "medium"}, headers=team["adm"][0]).status_code == 200
    _alert(db, org_id, "medium", rule="other", name="Other")
    db.commit()
    assert len(_list(client, team["ana"])) == 2


def test_an_attack_becomes_one_row_until_it_is_read(client, team, db):
    org_id = _org(db)
    for i in range(30):
        _alert(db, org_id, label=str(i))
    db.commit()
    _alert(db, org_id)
    db.commit()
    (n,) = _list(client, team["ana"])
    assert (n["title"], n["count"], n["target_id"]) == ("Brute force: 31 alerts", 31, None)
    assert client.post(f"{NOTIF}/read", json={}, headers=team["ana"][0]).json() == {"unread": 0}
    _alert(db, org_id)
    db.commit()
    assert [n["read"] for n in _list(client, team["ana"])] == [False, True]


def test_rolled_back_alerts_tell_nobody(client, team, db):
    _alert(db, _org(db))
    db.rollback()
    db.commit()
    assert _list(client, team["ana"]) == []


def test_real_log_ingestion_notifies(client, team, db):
    key, _ = _key(client, team["owner"][0])
    events = [_ssh_fail("root", "203.0.113.9") for _ in range(30)]
    r = _ingest(client, key, events, fmt="linux_auth")
    assert r.status_code in (200, 202), r.text
    high = {a.title for a in db.query(SiemAlert).filter(SiemAlert.severity.in_(["high", "critical"]))}
    assert high and set(_titles(client, team["ana"])) == high


# --- incidents and approvals --------------------------------------------------

def test_assignment(client, team):
    owner, (ana, ana_id) = team["owner"][0], team["ana"]
    inc = _new(client, owner)
    _set(client, owner, inc, assigned_to=ana_id)
    client.post(f"{INC}/{inc['id']}/tasks", json={"title": "Secret step", "assigned_to": ana_id}, headers=owner)
    (n,) = _list(client, team["ana"])
    assert n["count"] == 2 and n["target_id"] == inc["id"] and "Secret step" not in n["title"]
    # Taking something yourself is not news.
    mine = _new(client, ana)
    _set(client, ana, mine, assigned_to=ana_id)
    assert len(_list(client, team["ana"])) == 1


def test_action_requests_go_to_people_who_can_approve_them(client, team):
    ana = team["ana"][0]
    inc = _new(client, ana)
    member = next(o for o in client.get(f"{INC}/action-options", params={"kind": "suspend_member"}, headers=ana).json()
                  if "nt-vic" in o["label"])
    r = client.post(f"{INC}/{inc['id']}/actions", headers=ana,
                    json={"kind": "suspend_member", "target_id": member["id"], "reason": "Stolen account"})
    assert r.status_code == 201
    # A SOC manager cannot suspend members, so is not asked. The person who asked is not told either.
    assert _list(client, team["mgr"]) == [] and _list(client, team["ana"]) == []
    (n,) = _list(client, team["adm"])
    assert n["kind"] == "approval_needed" and "nt-vic" not in n["title"]
    assert _list(client, team["owner"], unread=True)

    action = r.json()["actions"][0]["id"]
    assert client.post(f"{INC}/{inc['id']}/actions/{action}/approve", headers=team["adm"][0]).status_code == 200
    # Decided: nobody else needs to look any more, and the person who asked learns the outcome.
    assert _list(client, team["owner"], unread=True) == []
    assert _titles(client, team["ana"])[0].startswith("Approved and done: Suspend a member")


def test_failed_action_keeps_the_request_and_says_nothing(client, team, monkeypatch):
    ana, adm = team["ana"][0], team["adm"][0]
    dev_id, _ = _collector(client, team["owner"][0], enable=False)
    inc = _new(client, ana)
    a = client.post(f"{INC}/{inc['id']}/actions", headers=ana, json={
        "kind": "revoke_device", "target_id": dev_id, "reason": "x"}).json()["actions"][0]["id"]

    def refuse(*args):
        raise HTTPException(409, "Cannot revoke this device.")

    monkeypatch.setattr(endpoint_service, "revoke_device", refuse)
    assert client.post(f"{INC}/{inc['id']}/actions/{a}/approve", headers=adm).status_code == 409
    assert _list(client, team["ana"]) == [] and len(_list(client, team["adm"], unread=True)) == 1


def test_withdrawn_request_disappears_only_when_nothing_else_waits(client, team):
    ana = team["ana"][0]
    inc = _new(client, ana)
    ids = [client.post(f"{INC}/{inc['id']}/actions", json={"kind": "other", "target": t, "reason": "r"},
                       headers=ana).json()["actions"][0]["id"] for t in ("one", "two")]
    assert _titles(client, team["mgr"]) == ["2 requests wait for your approval"]
    client.post(f"{INC}/{inc['id']}/actions/{ids[0]}/withdraw", headers=ana)
    assert len(_list(client, team["mgr"], unread=True)) == 1
    client.post(f"{INC}/{inc['id']}/actions/{ids[1]}/withdraw", headers=ana)
    assert _list(client, team["mgr"], unread=True) == []


def test_closing_approval(client, team):
    ana, mgr = team["ana"][0], team["mgr"][0]
    inc = _new(client, ana, severity="critical")
    for stage in ("open", "investigating", "contained", "eradication", "recovery", "resolved"):
        _set(client, ana, inc, status=stage)
    assert client.post(f"{INC}/{inc['id']}/close", json=CLOSE, headers=ana).status_code == 200
    assert _list(client, team["mgr"])[0]["title"].startswith("Closing waits for your approval")
    r = client.post(f"{INC}/{inc['id']}/close/reject", json={"reason": "More work"}, headers=mgr)
    assert r.status_code == 200, r.text
    assert _titles(client, team["ana"])[0].startswith("Closing rejected")
    assert _list(client, team["adm"], unread=True) == []


# --- maintenance tick ---------------------------------------------------------

def test_overdue_is_announced_once_per_due_date(client, team, db):
    owner, (_, ana_id) = team["owner"][0], team["ana"]
    mine, nobody, done = (_new(client, owner) for _ in range(3))
    _set(client, owner, mine, assigned_to=ana_id)
    client.post(f"{NOTIF}/read", json={}, headers=team["ana"][0])
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    db.query(Incident).update({"due_at": past})
    db.query(Incident).filter_by(id=uuid.UUID(done["id"])).update({"status": "resolved"})
    db.commit()
    assert incident_service.notify_overdue(db) == 2
    assert incident_service.notify_overdue(db) == 0
    assert _list(client, team["ana"], unread=True)[0]["target_id"] == mine["id"]
    assert _list(client, team["mgr"])[0]["target_id"] == nobody["id"]
    assert _list(client, team["aud"]) == []
    db.query(Incident).filter_by(id=uuid.UUID(mine["id"])).update({"due_at": past + timedelta(minutes=5)})
    db.commit()
    assert incident_service.notify_overdue(db) == 1


def test_overdue_falls_back_when_the_assignee_left(client, team, db):
    owner, (_, ana_id) = team["owner"][0], team["ana"]
    inc = _new(client, owner)
    _set(client, owner, inc, assigned_to=ana_id)
    db.query(OrganizationMember).filter_by(user_id=uuid.UUID(ana_id), role=OrgRole.SECURITY_ANALYST).update(
        {"status": MemberStatus.SUSPENDED})
    db.query(Incident).update({"due_at": datetime.now(timezone.utc) - timedelta(hours=1)})
    db.commit()
    incident_service.notify_overdue(db)
    assert len(_list(client, team["mgr"])) == 1
    assert client.get(NOTIF, headers=team["ana"][0]).status_code == 403


def test_offline_devices_are_one_notification(client, team, db):
    for host in ("pc-1", "pc-2"):
        _collector(client, team["owner"][0], host=host, enable=False)
    db.query(Device).update({"last_seen_at": datetime.now(timezone.utc) - timedelta(days=2)})
    db.commit()
    assert endpoint_service.check_offline(db) == 2
    (n,) = _list(client, team["mgr"])
    assert (n["title"], n["page"]) == ("2 devices stopped reporting", "endpoints")
    assert _list(client, team["ana"]) == []  # cannot manage devices


def _schedule(db, client, team, creator):
    asset = make_verified_asset(client, team["owner"][0])
    s = ScanSchedule(organization_id=_org(db), asset_id=uuid.UUID(asset), target_url="https://example.com",
                     frequency=ScheduleFrequency.DAILY, enabled=True, created_by=uuid.UUID(team[creator][1]),
                     next_run_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    db.add(s)
    db.commit()
    return s


def test_failed_scheduled_scan(client, team, db, monkeypatch):
    def boom(*a):
        raise job_runner.JobError("Target did not answer.")

    monkeypatch.setitem(job_runner.HANDLERS, JobKind.SCAN, boom)
    s = _schedule(db, client, team, "ana")
    assert schedule_service.run_due(db)["started"] == 1
    assert _titles(client, team["ana"]) == ["Scheduled scan failed: https://example.com"]
    assert _list(client, team["adm"]) == []
    # The person who made it can no longer scan: owners and admins are told instead.
    db.query(OrganizationMember).filter_by(user_id=uuid.UUID(team["ana"][1]), role=OrgRole.SECURITY_ANALYST).update(
        {"role": OrgRole.VIEWER})
    db.refresh(s)
    s.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    schedule_service.run_due(db)
    assert len(_list(client, team["adm"])) == 1 and _list(client, team["mgr"]) == []


def test_interrupted_scheduled_scan(client, team, db):
    s = _schedule(db, client, team, "ana")
    db.add(Job(organization_id=s.organization_id, kind=JobKind.SCAN, payload="{}", status=JobStatus.RUNNING,
               schedule_id=s.id, created_by=s.created_by, started_at=datetime.now(timezone.utc) - timedelta(hours=2)))
    db.commit()
    assert job_runner.recover(db, stale_only=True)["failed"] == 1
    assert len(_list(client, team["ana"])) == 1
    db.refresh(s)
    assert "Interrupted" in s.last_error


def test_cron_tick_covers_notifications(client, team, db, monkeypatch):
    from app.services import kev_service

    monkeypatch.setattr(settings, "CRON_SECRET", CRON)
    monkeypatch.setattr(kev_service, "sync_if_due", lambda db: None)
    _new(client, team["owner"][0])
    db.query(Incident).update({"due_at": datetime.now(timezone.utc) - timedelta(hours=1)})
    old = datetime.now(timezone.utc) - timedelta(days=31)
    db.add(Notification(organization_id=_org(db), user_id=uuid.UUID(team["ana"][1]), kind="siem_alert", title="old",
                        group_key="x", email_text="x", read_at=old, updated_at=old))
    db.commit()
    r = client.post(f"{API}/internal/cron/tick", headers={"X-Cron-Secret": CRON})
    assert r.status_code == 200 and (r.json()["overdue_incidents"], r.json()["purged_notifications"]) == (1, 1)


# --- reading ------------------------------------------------------------------

def test_people_only_touch_their_own_and_lose_what_their_role_loses(client, team, db):
    _alert(db, _org(db))
    db.commit()
    (mgr_n,) = _list(client, team["mgr"])
    client.post(f"{NOTIF}/read", json={"ids": [mgr_n["id"]]}, headers=team["ana"][0])
    assert client.get(f"{NOTIF}/unread-count", headers=team["mgr"][0]).json() == {"unread": 1}
    db.query(OrganizationMember).filter_by(user_id=uuid.UUID(team["mgr"][1]), role=OrgRole.SOC_MANAGER).update(
        {"role": OrgRole.VIEWER})
    db.commit()
    assert _list(client, team["mgr"]) == []
    assert client.get(f"{NOTIF}/unread-count", headers=team["mgr"][0]).json() == {"unread": 0}
    assert client.get(NOTIF).status_code == 401


def test_settings(client, team, outbox):
    ana = team["ana"][0]
    s = client.get(f"{NOTIF}/settings", headers=ana).json()
    kinds = {k["kind"] for k in s["kinds"]}
    assert s["email_available"] and "siem_alert" in kinds and "approval_needed" not in kinds
    assert all(k["email"] for k in s["kinds"])
    r = client.put(f"{NOTIF}/settings", json={"email": {"siem_alert": False}}, headers=ana)
    assert {k["kind"]: k["email"] for k in r.json()["kinds"]}["siem_alert"] is False
    assert client.put(f"{NOTIF}/settings", json={"email": {"nope": False}}, headers=ana).status_code == 422
    assert all(k["email"] for k in client.get(f"{NOTIF}/settings", headers=team["mgr"][0]).json()["kinds"])


# --- email --------------------------------------------------------------------

def test_one_email_without_details(client, team, db, outbox):
    org_id = _org(db)
    client.put(f"{NOTIF}/settings", json={"email": {"siem_alert": False}}, headers=team["mgr"][0])
    _alert(db, org_id, label="203.0.113.77")
    db.commit()
    inc = _new(client, team["owner"][0], title="CEO laptop stolen")
    _set(client, team["owner"][0], inc, assigned_to=team["ana"][1])
    assert notifications.deliver_due(db) == {"sent": 3}
    by_address = {m[0]: m for m in outbox}
    assert set(by_address) == {"nt-owner@example.com", "nt-adm@example.com", "nt-ana@example.com"}
    _, subject, _, lines, link = by_address["nt-ana@example.com"]
    assert subject == "2 new notifications"
    assert lines == ["High SIEM alert: Brute force", "An incident was assigned to you"]
    assert link.endswith(f"/?open=notifications&org={org_id}")
    assert "203.0.113.77" not in str(outbox) and "CEO" not in str(outbox)
    assert by_address["nt-adm@example.com"][4].split("?")[1].startswith("open=siem:")
    assert notifications.deliver_due(db) == {}
    assert _list(client, team["ana"])[0]["email_status"] == "sent"


def test_no_email_for_what_was_read_or_people_who_left(client, team, db, outbox):
    _alert(db, _org(db))
    db.commit()
    client.post(f"{NOTIF}/read", json={}, headers=team["ana"][0])
    db.query(OrganizationMember).filter_by(user_id=uuid.UUID(team["mgr"][1]), role=OrgRole.SOC_MANAGER).update(
        {"status": MemberStatus.SUSPENDED})
    db.query(User).filter_by(id=uuid.UUID(team["adm"][1])).update({"is_verified": False})
    db.commit()
    notifications.deliver_due(db)
    assert [m[0] for m in outbox] == ["nt-owner@example.com"]


def test_hourly_limit_delays_but_does_not_drop(client, team, db, outbox):
    org_id = _org(db)
    for name in ("owner", "adm", "mgr"):
        client.put(f"{NOTIF}/settings", json={"email": {"siem_alert": False}}, headers=team[name][0])
    for i in range(notifications.MAX_EMAILS_PER_HOUR + 3):
        _alert(db, org_id, rule=f"r{i}", name=f"Rule {i}")
        db.commit()
        notifications.deliver_due(db)
    assert len(outbox) == notifications.MAX_EMAILS_PER_HOUR
    db.query(Notification).filter(Notification.emailed_at.is_not(None)).update(
        {"emailed_at": datetime.now(timezone.utc) - timedelta(hours=2)})
    _due_now(db)
    assert notifications.deliver_due(db) == {"sent": 1}
    assert len(outbox[-1][3]) == 3


def test_failed_email_is_retried_then_shown_as_failed(client, team, db, outbox, monkeypatch):
    def broken(*a):
        raise OSError("down")

    monkeypatch.setattr(email_service, "send_notification_email", broken)
    inc = _new(client, team["owner"][0])
    _set(client, team["owner"][0], inc, assigned_to=team["ana"][1])
    assert notifications.deliver_due(db) == {"failed": 1}
    assert notifications.deliver_due(db) == {}  # waits before trying again
    for _ in notifications.RETRY_AFTER:
        assert _list(client, team["ana"])[0]["email_status"] == "pending"
        _due_now(db)
        assert notifications.deliver_due(db) == {"failed": 1}
    assert _list(client, team["ana"])[0]["email_status"] == "failed"
    _due_now(db)
    assert notifications.deliver_due(db) == {}


def test_sending_starts_after_the_change_is_saved(client, team, db, outbox, monkeypatch):
    started = []
    monkeypatch.setattr(notifications, "kick", lambda: started.append(1))
    _alert(db, _org(db))
    db.flush()
    assert not started
    db.commit()
    db.commit()
    assert started == [1]


def test_without_email_setup_the_list_still_works(client, team, db):
    _alert(db, _org(db))
    db.commit()
    assert _list(client, team["ana"])[0]["email_status"] == "none"
    assert client.post(f"{NOTIF}/test-email", headers=team["ana"][0]).status_code == 503


def test_test_email_goes_to_the_caller_only(client, team, outbox):
    assert client.post(f"{NOTIF}/test-email", headers=team["ana"][0]).status_code == 204
    assert [m[0] for m in outbox] == ["nt-ana@example.com"]


def test_email_body_escapes_the_organization_name(monkeypatch):
    got = []
    monkeypatch.setattr(email_service, "_send", lambda *a: got.append(a))
    email_service.send_notification_email("a@example.com", "Test", "<img src=x>", ["Line"], "https://x.test/?open=siem&org=1")
    assert "<img" not in got[0][3] and "open=siem&amp;org=1" in got[0][3] and "<img" not in got[0][1]


def test_organization_default(client, team, db):
    assert db.get(Organization, _org(db)).notify_min_severity == "high"
