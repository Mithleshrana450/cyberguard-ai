"""Phase 4.9a: stages, ownership, tasks, playbooks, links, closing, timeline and report."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.models.admin import AuditLog
from app.models.endpoint import Device
from app.models.incident import Incident, IncidentStatus
from app.models.organization import MemberStatus, OrganizationMember
from app.models.phishing import PhishingAnalysis
from app.models.siem import SiemAlert
from app.services.incident_workflow import is_valid_transition
from tests.conftest import TestingSessionLocal
from tests.test_forensic_cases import _join
from tests.test_network_monitoring import API, _collector, _signup

INC = f"{API}/incidents"
CLOSE = {"root_cause": "Reused password", "summary": "Password reset", "lessons_learned": "Turn on MFA"}


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


@pytest.fixture
def team(client):
    people = {"owner": (_signup(client, "ir-owner@example.com"), None)}
    for name, role in (("ana", "security_analyst"), ("ben", "incident_responder"), ("mgr", "soc_manager"),
                       ("aud", "auditor"), ("vic", "viewer"), ("vul", "vulnerability_manager")):
        people[name] = _join(client, "ir-owner@example.com", f"ir-{name}@example.com", role)
    return people


def _new(client, h, severity="medium", **kw):
    r = client.post(INC, json={"title": "Odd sign-in", "description": "Seen at night", "severity": severity, **kw},
                    headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _set(client, h, inc, expect=200, **body):
    r = client.patch(f"{INC}/{inc['id']}", json=body, headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def _actions(inc):
    return [t["action"] for t in inc["timeline"]]


# ---------------------------------------------------------------- stages and ownership

def test_every_transition():
    s = IncidentStatus
    working = {s.OPEN, s.INVESTIGATING, s.CONTAINED, s.ERADICATION, s.RECOVERY}
    for a in s:
        for b in s:
            if a == b:
                expected = True
            elif a == s.CLOSED:
                expected = b == s.OPEN
            elif b == s.CLOSED:
                expected = a == s.RESOLVED
            else:
                expected = b in working or b == s.RESOLVED
            assert is_valid_transition(a, b) is expected, (a, b)


def test_lifecycle_timeline_and_audit(client, team, db):
    ana, ana_id = team["ana"]
    inc = _new(client, ana)
    assert inc["status"] == "new" and "closed" not in inc["next_statuses"] and not inc["overdue"]
    for stage in ("open", "investigating", "contained", "eradication", "recovery", "resolved"):
        inc = _set(client, ana, inc, status=stage)
    _set(client, ana, inc, expect=400, status="closed")
    _set(client, ana, inc, expect=400, status="new")
    inc = _set(client, ana, inc, assigned_to=ana_id)
    assert inc["assignee"]["email"] == "ir-ana@example.com"
    inc = _set(client, ana, inc, assigned_to=None)
    assert inc["assigned_to"] is None
    closed = client.post(f"{INC}/{inc['id']}/close", json={"root_cause": "Typo", "summary": "False alarm"},
                         headers=ana).json()
    assert closed["status"] == "closed" and closed["root_cause"] == "Typo" and closed["next_statuses"] == ["open"]
    assert _actions(closed) == ["closed", "unassigned", "assigned"] + ["status_changed"] * 6 + ["created"]
    assert closed["timeline"][3]["text"] == "recovery to resolved"
    # Closed is read-only.
    for body in ({"severity": "low"}, {"status": "investigating"}, {"assigned_to": ana_id}):
        _set(client, ana, inc, expect=409, **body)
    for path, body in (("notes", {"content": "x"}), ("tasks", {"title": "x"}), ("playbook", {"playbook": "malware"}),
                       ("links", {"kind": "device", "target_id": str(uuid.uuid4())}), ("close", CLOSE)):
        assert client.post(f"{INC}/{inc['id']}/{path}", json=body, headers=ana).status_code == 409, path
    again = _set(client, ana, inc, status="open")
    assert again["closed_at"] is None and again["root_cause"] == ""
    assert "Root cause: Typo" in next(t["text"] for t in again["timeline"] if t["action"] == "closed")
    actions = {a for (a,) in db.query(AuditLog.action)}
    assert {"incident.created", "incident.status_changed", "incident.closed", "incident.reopened"} <= actions


def test_due_date_follows_severity_until_someone_sets_it(client, team, db):
    ana = team["ana"][0]
    inc = _new(client, ana, "high")
    parse = datetime.fromisoformat
    assert parse(inc["due_at"]) - parse(inc["created_at"]) == timedelta(days=3)
    inc = _set(client, ana, inc, severity="low")
    assert parse(inc["due_at"]) - parse(inc["created_at"]) == timedelta(days=30)
    past = "2026-01-02T03:04:00+00:00"
    inc = _set(client, ana, inc, due_at=past)
    assert inc["overdue"]
    inc = _set(client, ana, inc, severity="high")
    assert parse(inc["due_at"]) == parse(past)
    assert len(client.get(INC, params={"overdue": True}, headers=ana).json()) == 1
    assert _set(client, ana, inc, status="resolved")["overdue"] is False
    assert client.get(INC, params={"overdue": True}, headers=ana).json() == []
    assert _set(client, ana, inc, due_at=None)["due_at"] is None
    # An incident from before this phase has no due date and must keep working.
    db.query(Incident).update({"due_at": None})
    db.commit()
    assert _set(client, ana, inc, severity="low")["due_at"] is None


def test_filters(client, team):
    ana, ana_id = team["ana"]
    first = _new(client, ana, "high", title="Alpha 100%")
    second = _new(client, ana, "low", title="Beta")
    _set(client, ana, first, assigned_to=ana_id)
    _set(client, ana, second, status="resolved")
    client.post(f"{INC}/{second['id']}/close", json=CLOSE, headers=ana)

    def titles(**params):
        return [i["title"] for i in client.get(INC, params=params, headers=ana).json()]

    assert titles() == ["Beta", "Alpha 100%"]
    assert titles(active=True) == titles(severity="high") == titles(assigned="me") == titles(q="100%") == ["Alpha 100%"]
    assert titles(assigned="nobody") == titles(status_filter="closed") == ["Beta"]
    assert titles(q="_") == [] and titles(limit=1, offset=1) == ["Alpha 100%"]


# ---------------------------------------------------------------- roles and organizations

def test_roles(client, team):
    inc = _new(client, team["vic"][0])  # viewers can still report
    url = f"{INC}/{inc['id']}"
    for who, read, note, manage, approve in (("vic", 200, 403, 403, 403), ("aud", 200, 403, 403, 403),
                                             ("vul", 200, 201, 403, 403), ("ana", 200, 201, 200, 403),
                                             ("ben", 200, 201, 200, 403), ("mgr", 200, 201, 200, 409),
                                             ("owner", 200, 201, 200, 409)):
        h = team[who][0]
        assert client.get(url, headers=h).status_code == read, who
        assert client.post(f"{url}/notes", json={"content": "x"}, headers=h).status_code == note, who
        assert client.patch(url, json={"severity": "medium"}, headers=h).status_code == manage, who
        assert client.get(f"{INC}/assignees", headers=h).status_code == manage, who
        assert client.post(f"{url}/close/approve", headers=h).status_code == approve, who
        body = {"name": f"Mine {who}", "steps": [{"title": "Step"}]}
        assert client.post(f"{INC}/playbooks", json=body, headers=h).status_code == (201 if approve == 409 else 403), who
    assert client.get(f"{url}/report.pdf", headers=team["aud"][0]).status_code == 200
    assert client.get(f"{url}/report.pdf", headers=team["vic"][0]).status_code == 403
    emails = {p["email"] for p in client.get(f"{INC}/assignees", headers=team["ana"][0]).json()}
    assert emails == {f"ir-{n}@example.com" for n in ("owner", "ana", "ben", "mgr")}
    _set(client, team["ana"][0], inc, expect=400, assigned_to=team["vic"][1])


def test_other_organizations_get_nothing(client, team):
    owner = team["owner"][0]
    inc = _new(client, owner)
    task = client.post(f"{INC}/{inc['id']}/tasks", json={"title": "T"}, headers=owner).json()["tasks"][0]
    book = client.post(f"{INC}/playbooks", json={"name": "Ours", "steps": [{"title": "S"}]}, headers=owner).json()
    other = _signup(client, "ir-other@example.com")
    url = f"{INC}/{inc['id']}"
    for method, path, body in (
            ("get", "", None), ("patch", "", {"severity": "low"}), ("post", "/notes", {"content": "x"}),
            ("post", "/close", CLOSE), ("post", "/close/approve", None), ("post", "/close/reject", {"reason": "x"}),
            ("post", "/tasks", {"title": "x"}), ("patch", f"/tasks/{task['id']}", {"status": "done"}),
            ("post", "/playbook", {"playbook": "malware"}), ("get", "/report.pdf", None),
            ("post", "/links", {"kind": "device", "target_id": str(uuid.uuid4())}),
            ("delete", f"/links/device/{uuid.uuid4()}", None)):
        assert client.request(method, url + path, json=body, headers=other).status_code == 404, path
    assert client.get(INC, headers=other).json() == []
    mine = _new(client, other)
    assert client.patch(f"{INC}/{mine['id']}/tasks/{task['id']}", json={"status": "done"}, headers=other).status_code == 404
    assert client.post(f"{INC}/{mine['id']}/playbook", json={"playbook": book["id"]}, headers=other).status_code == 404
    assert client.delete(f"{INC}/playbooks/{book['id']}", headers=other).status_code == 404
    assert all(p["built_in"] for p in client.get(f"{INC}/playbooks", headers=other).json())
    _set(client, other, mine, expect=400, assigned_to=team["ana"][1])


# ---------------------------------------------------------------- tasks and playbooks

def test_tasks_and_playbooks(client, team):
    ana, ana_id = team["ana"]
    inc = _new(client, ana)
    url = f"{INC}/{inc['id']}"
    inc = client.post(f"{url}/playbook", json={"playbook": "phishing"}, headers=ana).json()
    count = len(inc["tasks"])
    assert count == 8 and inc["open_tasks"] == 8 and inc["tasks"][0]["playbook"] == "Phishing email"
    assert client.post(f"{url}/playbook", json={"playbook": "phishing"}, headers=ana).status_code == 409
    assert client.post(f"{url}/playbook", json={"playbook": "nope"}, headers=ana).status_code == 404
    inc = client.post(f"{url}/tasks", json={"title": "Call the user", "assigned_to": ana_id}, headers=ana).json()
    assert inc["tasks"][-1]["title"] == "Call the user" and inc["tasks"][-1]["assignee"]["user_id"] == ana_id
    ids = [t["id"] for t in inc["tasks"]]
    done = client.patch(f"{url}/tasks/{ids[0]}", json={"status": "done"}, headers=ana).json()["tasks"][0]
    assert done["finished_by"]["user_id"] == ana_id and done["finished_at"]
    assert client.patch(f"{url}/tasks/{ids[1]}", json={"status": "skipped"}, headers=ana).status_code == 422
    skipped = client.patch(f"{url}/tasks/{ids[1]}", json={"status": "skipped", "skip_reason": "One recipient"}, headers=ana)
    assert skipped.json()["tasks"][1]["skip_reason"] == "One recipient" and skipped.json()["open_tasks"] == count - 1
    again = client.patch(f"{url}/tasks/{ids[1]}", json={"status": "open"}, headers=ana).json()["tasks"][1]
    assert again["skip_reason"] == "" and again["finished_by"] is None
    # Open tasks block closing.
    _set(client, ana, inc, status="resolved")
    r = client.post(f"{url}/close", json=CLOSE, headers=ana)
    assert r.status_code == 409 and "8 open task" in r.json()["detail"]
    for task_id in ids[1:]:
        client.patch(f"{url}/tasks/{task_id}", json={"status": "done"}, headers=ana)
    assert client.post(f"{url}/close", json=CLOSE, headers=ana).json()["status"] == "closed"


def test_own_playbooks(client, team):
    mgr = team["mgr"][0]
    body = {"name": "Lost phone", "steps": [{"title": "Lock it", "details": "Remotely"}, {"title": "Wipe it"}]}
    book = client.post(f"{INC}/playbooks", json=body, headers=mgr).json()
    assert not book["built_in"] and len(book["steps"]) == 2
    for name in ("lost PHONE", "Phishing email"):
        assert client.post(f"{INC}/playbooks", json={**body, "name": name}, headers=mgr).status_code == 409
    assert client.post(f"{INC}/playbooks", json={"name": "Empty", "steps": []}, headers=mgr).status_code == 422
    inc = _new(client, mgr)
    inc = client.post(f"{INC}/{inc['id']}/playbook", json={"playbook": book["id"]}, headers=mgr).json()
    changed = client.put(f"{INC}/playbooks/{book['id']}", json={**body, "steps": [{"title": "New"}]}, headers=mgr)
    assert changed.json()["steps"] == [{"title": "New", "details": ""}]
    assert client.put(f"{INC}/playbooks/malware", json=body, headers=mgr).status_code == 404
    assert client.delete(f"{INC}/playbooks/{book['id']}", headers=mgr).status_code == 204
    after = client.get(f"{INC}/{inc['id']}", headers=mgr).json()
    assert [t["title"] for t in after["tasks"]] == ["Lock it", "Wipe it"]


# ---------------------------------------------------------------- closing

def test_closing_a_critical_incident_needs_two_people(client, team):
    ana, mgr, owner = team["ana"][0], team["mgr"][0], team["owner"][0]
    inc = _new(client, ana, "critical")
    url = f"{INC}/{inc['id']}"
    assert client.post(f"{url}/close", json=CLOSE, headers=mgr).status_code == 409  # not resolved
    _set(client, ana, inc, status="resolved")
    # Lowering the severity must not be a way around the approval.
    assert _set(client, owner, inc, severity="high")["close_needs_approval"]
    assert client.post(f"{url}/close", json={**CLOSE, "lessons_learned": " "}, headers=mgr).status_code == 422
    waiting = client.post(f"{url}/close", json=CLOSE, headers=mgr).json()
    assert waiting["status"] == "resolved" and waiting["awaiting_approval"] and not waiting["pending_close"]["can_decide"]
    assert client.post(f"{url}/close", json={**CLOSE, "summary": "Changed"}, headers=owner).status_code == 409
    assert client.post(f"{url}/close/approve", headers=mgr).status_code == 403  # own request
    assert client.post(f"{url}/close/reject", json={"reason": "x"}, headers=mgr).status_code == 403
    assert client.post(f"{url}/close/approve", headers=ana).status_code == 403  # may not approve
    assert client.get(url, headers=owner).json()["pending_close"]["can_decide"]
    assert len(client.get(INC, params={"awaiting_approval": True}, headers=owner).json()) == 1
    rejected = client.post(f"{url}/close/reject", json={"reason": "Check the logs"}, headers=owner).json()
    assert rejected["status"] == "resolved" and rejected["pending_close"] is None
    assert rejected["timeline"][0]["text"] == "Check the logs"
    # New work withdraws a request.
    client.post(f"{url}/close", json=CLOSE, headers=mgr)
    task = client.post(f"{url}/tasks", json={"title": "Check the logs"}, headers=ana).json()
    assert task["pending_close"] is None and task["timeline"][0]["action"] == "close_withdrawn"
    client.patch(f"{url}/tasks/{task['tasks'][0]['id']}", json={"status": "done"}, headers=ana)
    client.post(f"{url}/close", json=CLOSE, headers=mgr)
    assert _set(client, ana, inc, status="investigating")["pending_close"] is None
    assert client.post(f"{url}/close/approve", headers=owner).status_code == 409
    _set(client, ana, inc, status="resolved")
    client.post(f"{url}/close", json=CLOSE, headers=mgr)
    closed = client.post(f"{url}/close/approve", headers=owner).json()
    assert closed["status"] == "closed" and closed["timeline"][0]["actor"]["email"] == "ir-owner@example.com"
    assert "Requested by Tester <ir-mgr@example.com>" in closed["timeline"][0]["text"]
    assert client.post(f"{url}/close/approve", headers=owner).status_code == 409


def test_one_person_organization_can_close_and_it_is_recorded(client):
    h = _signup(client, "ir-solo@example.com")
    inc = _new(client, h, "critical")
    _set(client, h, inc, status="resolved")
    closed = client.post(f"{INC}/{inc['id']}/close", json=CLOSE, headers=h).json()
    assert closed["status"] == "closed" and "without a second approval" in closed["timeline"][0]["text"]


def test_high_needs_lessons_and_medium_does_not(client, team):
    ana = team["ana"][0]
    for severity, code in (("high", 422), ("medium", 200)):
        inc = _new(client, ana, severity)
        _set(client, ana, inc, status="resolved")
        r = client.post(f"{INC}/{inc['id']}/close", json={"root_cause": "a", "summary": "b"}, headers=ana)
        assert r.status_code == code


# ---------------------------------------------------------------- links

def _alert(db, org_id, title="Brute force"):
    alert = SiemAlert(organization_id=org_id, rule_id="r", dedup_key=str(uuid.uuid4()), title=title, description="d",
                      severity="high", group_label="g")
    db.add(alert)
    db.commit()
    return alert


def test_links_respect_access(client, team, db):
    ana, owner, vul = team["ana"][0], team["owner"][0], team["vul"][0]
    org = uuid.UUID(ana["X-Organization-Id"])
    inc = _new(client, ana)
    url = f"{INC}/{inc['id']}"
    dev_id, _ = _collector(client, owner, enable=False)
    alert_id = str(_alert(db, org).id)
    mail = client.post(f"{API}/phishing/analyze-url", json={"url": "http://bad.example/login"}, headers=ana).json()["id"]
    case = client.post(f"{API}/forensics/cases", json={"title": "Secret case"}, headers=ana).json()["id"]
    for kind, target in (("device", dev_id), ("alert", alert_id), ("phishing", mail), ("case", case)):
        options = client.get(f"{INC}/link-options", params={"kind": kind}, headers=ana).json()
        assert target in [o["id"] for o in options], kind
        r = client.post(f"{url}/links", json={"kind": kind, "target_id": target}, headers=ana)
        assert r.status_code == 201, (kind, r.text)
        assert client.post(f"{url}/links", json={"kind": kind, "target_id": target}, headers=ana).status_code == 409
    seen = r.json()
    assert {x["kind"] for x in seen["links"]} == {"device", "alert", "phishing", "case"} and seen["hidden_links"] == 0
    assert client.get(f"{INC}/link-options", params={"kind": "alert"}, headers=ana).json() == []
    db.expire_all()
    assert str(db.get(SiemAlert, uuid.UUID(alert_id)).incident_id) == inc["id"]

    # Ben is not on the forensic case; the vulnerability manager has no access to any of the four.
    ben = client.get(url, headers=team["ben"][0]).json()
    assert ben["hidden_links"] == 1 and "case" not in {x["kind"] for x in ben["links"]}
    other = client.get(url, headers=vul)
    assert other.json()["links"] == [] and other.json()["hidden_links"] == 4
    assert "Secret case" not in other.text and "collector-01" not in other.text
    assert client.post(f"{INC}/{inc['id']}/links", json={"kind": "case", "target_id": case},
                       headers=team["ben"][0]).status_code == 404
    assert client.delete(f"{url}/links/case/{case}", headers=team["ben"][0]).status_code == 404

    db.query(PhishingAnalysis).delete()
    db.commit()
    gone = next(x for x in client.get(url, headers=ana).json()["links"] if x["kind"] == "phishing")
    assert gone["deleted"]
    for kind, target in (("device", dev_id), ("alert", alert_id), ("phishing", mail), ("case", case)):
        left = client.delete(f"{url}/links/{kind}/{target}", headers=ana)
        assert left.status_code == 200, (kind, left.text)
    assert left.json()["links"] == []
    db.expire_all()
    assert db.get(SiemAlert, uuid.UUID(alert_id)).incident_id is None and db.query(Device).count() == 1


def test_links_made_elsewhere_are_shown(client, team, db):
    ana = team["ana"][0]
    alert = _alert(db, uuid.UUID(ana["X-Organization-Id"]))
    inc_id = client.post(f"{API}/siem/detections/{alert.id}/incident", headers=ana).json()["incident_id"]
    case = client.post(f"{API}/forensics/cases", json={"title": "C", "incident_id": inc_id}, headers=ana).json()
    inc = client.get(f"{INC}/{inc_id}", headers=ana).json()
    assert inc["status"] == "new" and inc["due_at"] and [x["kind"] for x in inc["links"]] == ["alert", "case"]
    assert inc["links"][1]["removable"] is False
    assert client.delete(f"{INC}/{inc_id}/links/case/{case['id']}", headers=ana).status_code == 409


def test_cannot_link_another_organizations_records(client, team, db):
    other = _signup(client, "ir-other2@example.com")
    org = db.query(OrganizationMember.organization_id).order_by(OrganizationMember.created_at.desc()).first()[0]
    alert = _alert(db, org, "Private alert")
    dev_id, _ = _collector(client, other, enable=False)
    ana = team["ana"][0]
    inc = _new(client, ana)
    for kind, target in (("alert", str(alert.id)), ("device", dev_id)):
        assert client.get(f"{INC}/link-options", params={"kind": kind}, headers=ana).json() == []
        r = client.post(f"{INC}/{inc['id']}/links", json={"kind": kind, "target_id": target}, headers=ana)
        assert r.status_code == 404


# ---------------------------------------------------------------- report

def test_report_with_hostile_text(client, team):
    ana = team["ana"][0]
    inc = _new(client, ana, title="<b>&\"x\" Дело", description="<img src='file:///etc/passwd'/>" + "long " * 1900)
    url = f"{INC}/{inc['id']}"
    client.post(f"{url}/playbook", json={"playbook": "data_leak"}, headers=ana)
    client.post(f"{url}/notes", json={"content": "<para>" + "n" * 3900}, headers=ana)
    r = client.get(f"{url}/report.pdf", headers=ana)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    summary = client.get(f"{API}/reports/summary", headers=ana)
    assert summary.status_code != 200 or summary.json()["open_incidents"] == 1


def test_times_are_utc(client, team):
    inc = _new(client, team["ana"][0])
    assert inc["created_at"].endswith("Z") and inc["timeline"][0]["time"].endswith("Z")
    assert abs(datetime.fromisoformat(inc["created_at"]) - datetime.now(timezone.utc)) < timedelta(minutes=1)
