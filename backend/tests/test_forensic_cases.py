"""Phase 4.8a: investigations, evidence, custody log, access rules and the case report."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from app.models.admin import AuditLog
from app.models.forensics import CustodyEntry, ForensicCase, ForensicNote, ForensicsRecord
from app.models.organization import MemberStatus, OrganizationMember, OrgRole
from app.models.user import User
from app.services import case_report, custody_log
from tests.conftest import TestingSessionLocal
from tests.test_network_monitoring import API, _signup

CASES = f"{API}/forensics/cases"
WHEN = "2026-12-20T10:00:00+05:30"


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


def _join(client, owner_email, email, role):
    """A second account that is a member of the owner's organization with the given role."""
    h = _signup(client, email)
    s = TestingSessionLocal()
    owner, user = (s.query(User).filter(User.email == e).one() for e in (owner_email, email))
    org_id = s.query(OrganizationMember).filter(OrganizationMember.user_id == owner.id).one().organization_id
    s.add(OrganizationMember(organization_id=org_id, user_id=user.id, role=OrgRole(role), status=MemberStatus.ACTIVE))
    s.commit()
    uid = str(user.id)
    s.close()
    return {**h, "X-Organization-Id": str(org_id)}, uid


@pytest.fixture
def team(client):
    owner = _signup(client, "fc-owner@example.com")
    people = {"owner": (owner, None)}
    for name, role in (("ana", "security_analyst"), ("ben", "incident_responder"), ("aud", "auditor"),
                       ("vic", "viewer"), ("mgr", "soc_manager")):
        people[name] = _join(client, "fc-owner@example.com", f"fc-{name}@example.com", role)
    return people


def _case(client, h, **kw):
    r = client.post(CASES, json={"title": "Laptop theft", **kw}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _add(client, h, case_id, data=b"evidence bytes", name="disk.log", expect=201, **kw):
    form = {"source": "Laptop LT-14", "collected_by": "Ana", "collected_at": WHEN, **kw}
    r = client.post(f"{CASES}/{case_id}/evidence", files={"file": (name, data)}, data=form, headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def _log(client, h, case_id):
    return client.get(f"{CASES}/{case_id}/custody", headers=h).json()["entries"]


def _check(client, h, case_id):
    return client.get(f"{CASES}/{case_id}/custody/verify", headers=h).json()


# ---------------------------------------------------------------- access

def test_only_members_managers_and_auditors_see_a_case(client, team):
    ana, _ = team["ana"]
    case = _case(client, ana)
    assert case["number"] == 1 and case["lead"]["email"] == "fc-ana@example.com" and case["can_manage"]
    url = f"{CASES}/{case['id']}"
    for who, code in (("owner", 200), ("mgr", 200), ("aud", 200), ("ben", 404), ("vic", 403)):
        assert client.get(url, headers=team[who][0]).status_code == code, who
    assert client.get(CASES, headers=team["ben"][0]).json() == []
    ben, ben_id = team["ben"]
    for method, path, body in (("get", "/custody", None), ("get", "/custody/verify", None), ("get", "/report.pdf", None),
                               ("post", "/notes", {"content": "x"}), ("post", "/close", {"summary": "x"}),
                               ("post", "/members", {"user_id": ben_id}), ("patch", "", {"title": "x"})):
        r = client.request(method, url + path, json=body, headers=ben)
        assert r.status_code == 404, (path, r.text)
    # Once added, Ben can work on the case but not manage it.
    assert client.post(f"{url}/members", json={"user_id": ben_id}, headers=ana).status_code == 200
    seen = client.get(url, headers=ben).json()
    assert seen["can_write"] and not seen["can_manage"]
    assert client.post(f"{url}/notes", json={"content": "Imaged the disk"}, headers=ben).status_code == 201
    for path, body in (("/close", {"summary": "x"}), ("/members", {"user_id": ben_id})):
        assert client.post(url + path, json=body, headers=ben).status_code == 403
    # Auditors read everything and change nothing.
    aud = team["aud"][0]
    assert client.get(url, headers=aud).json()["can_write"] is False
    assert client.post(f"{url}/notes", json={"content": "x"}, headers=aud).status_code == 403
    assert client.get(f"{url}/report.pdf", headers=aud).status_code == 200
    # Removed again: no access.
    assert client.delete(f"{url}/members/{ben_id}", headers=ana).status_code == 204
    assert client.get(url, headers=ben).status_code == 404


def test_other_organizations_cannot_reach_cases_or_people(client, team):
    case = _case(client, team["owner"][0])
    ev = _add(client, team["owner"][0], case["id"])["evidence"][0]
    other = _signup(client, "fc-other@example.com")
    url = f"{CASES}/{case['id']}"
    for method, path in (("get", ""), ("get", "/custody"), ("get", "/custody/verify"), ("get", "/report.pdf"),
                         ("get", f"/evidence/{ev['id']}")):
        assert client.request(method, url + path, headers=other).status_code == 404
    assert client.get(CASES, headers=other).json() == []
    mine = _case(client, other)
    assert mine["number"] == 1  # numbering is per organization
    assert client.post(f"{CASES}/{mine['id']}/members", json={"user_id": team["ana"][1]}, headers=other).status_code == 422
    assert client.post(f"{CASES}/{mine['id']}/evidence/existing", json={
        "record_id": ev["record"]["id"], "source": "x", "collected_by": "x", "collected_at": WHEN},
        headers=other).status_code == 404
    assert client.get(f"{CASES}/{mine['id']}/evidence/{ev['id']}", headers=other).status_code == 404
    incident = client.post(f"{API}/incidents", json={"title": "Private", "description": "abc", "severity": "low"},
                           headers=team["owner"][0]).json()
    assert client.post(CASES, json={"title": "x", "incident_id": incident["id"]}, headers=other).status_code == 404
    people = client.get(f"{API}/forensics/assignees", headers=team["ana"][0]).json()
    assert {p["email"] for p in people} == {f"fc-{n}@example.com" for n in ("owner", "ana", "ben", "mgr")}


def test_files_disappear_from_the_shared_list_once_in_a_case(client, team):
    ana, ben = team["ana"][0], team["ben"][0]
    r = client.post(f"{API}/forensics/analyze", files={"file": ("a.txt", b"loose file")}, headers=ben).json()
    listing = f"{API}/forensics/analyses"
    assert len(client.get(listing, headers=ben).json()) == 1
    case = _case(client, ana)
    body = {"record_id": r["id"], "source": "Mail server", "collected_by": "Ben", "collected_at": WHEN}
    added = client.post(f"{CASES}/{case['id']}/evidence/existing", json=body, headers=ana)
    assert added.status_code == 201 and added.json()["evidence"][0]["record"]["id"] == r["id"]
    assert client.get(listing, headers=ben).json() == [] and len(client.get(listing, headers=ana).json()) == 1
    assert client.get(f"{listing}/{r['id']}", headers=ben).status_code == 404
    verify = {"files": {"file": ("a.txt", b"loose file")}}
    assert client.post(f"{listing}/{r['id']}/verify", headers=ben, **verify).status_code == 404
    # The old check route still works for people on the case, and lands in the custody log.
    assert client.post(f"{listing}/{r['id']}/verify", headers=ana, **verify).json()["is_match"]
    assert _log(client, ana, case["id"])[0]["action"] == "evidence.checked"
    second = _case(client, ana)
    assert client.post(f"{CASES}/{second['id']}/evidence/existing", json=body, headers=ana).status_code == 409


# ---------------------------------------------------------------- evidence and custody

def test_evidence_lifecycle_is_fully_logged(client, team, db):
    ana, ana_id = team["ana"]
    ben, ben_id = team["ben"]
    case = _case(client, ana)
    url = f"{CASES}/{case['id']}"
    body = _add(client, ana, case["id"], b"original", description="Syslog export")
    ev = body["evidence"][0]
    assert ev["number"] == 1 and ev["custodian"]["user_id"] == ana_id
    assert ev["collected_at"] == "2026-12-20T04:30:00Z"
    assert all(t.endswith("Z") for t in (body["created_at"], ev["added_at"], body["timeline"][0]["time"]))
    assert _add(client, ana, case["id"], b"original", expect=409)["detail"].endswith("E-1.")
    assert _add(client, ana, case["id"], b"second")["evidence"][1]["number"] == 2
    assert client.get(f"{url}/evidence/{ev['id']}", headers=ana).status_code == 200
    good = client.post(f"{url}/evidence/{ev['id']}/verify", files={"file": ("x", b"original")}, headers=ana).json()
    bad = client.post(f"{url}/evidence/{ev['id']}/verify", files={"file": ("x", b"changed")}, headers=ana).json()
    assert good["is_match"] and not bad["is_match"]

    move = f"{url}/evidence/{ev['id']}/transfer"
    give = {"to_user_id": ben_id, "reason": "Ben analyses the disk"}
    assert client.post(move, json=give, headers=ana).status_code == 409  # not on the case yet
    client.post(f"{url}/members", json={"user_id": ben_id}, headers=ana)
    after = client.post(move, json=give, headers=ana).json()
    assert after["evidence"][0]["custodian"]["user_id"] == ben_id
    assert client.delete(f"{url}/members/{ben_id}", headers=ana).status_code == 409  # still holds evidence
    assert client.post(f"{url}/evidence/{after['evidence'][1]['id']}/transfer", json={"to_user_id": ben_id, "reason": "x"},
                       headers=ben).status_code == 403  # Ben does not hold E-2

    log = _log(client, ana, case["id"])
    assert [e["action"] for e in reversed(log)] == [
        "case.created", "evidence.added", "evidence.added", "evidence.viewed", "evidence.checked", "evidence.checked",
        "member.added", "evidence.transferred"]
    assert [e["seq"] for e in log] == list(range(8, 0, -1))
    assert log[0]["details"] == {"from": "Tester <fc-ana@example.com>", "to": "Tester <fc-ben@example.com>",
                                 "reason": "Ben analyses the disk"}
    assert [e["details"].get("match") for e in log if e["action"] == "evidence.checked"] == [False, True]
    assert _check(client, ana, case["id"]) == {"ok": True, "entries": 8, "head": log[0]["entry_hash"], "problems": []}
    # The file content is not kept.
    row = db.query(ForensicsRecord).filter(ForensicsRecord.sha256_hash == ev["record"]["sha256_hash"]).one()
    assert "original" not in json.dumps({c.name: str(getattr(row, c.name)) for c in row.__table__.columns})
    actions = {a for (a,) in db.query(AuditLog.action)}
    assert {"forensics.case_created", "forensics.evidence_added", "forensics.evidence_transferred",
            "forensics.member_added"} <= actions


def test_views_are_logged_without_flooding(client, team, db):
    ana, mgr = team["ana"][0], team["mgr"][0]
    case = _case(client, ana)
    for _ in range(3):
        client.get(f"{CASES}/{case['id']}", headers=mgr)
    assert [e["action"] for e in _log(client, ana, case["id"])] == ["case.viewed", "case.created"]
    detail = client.get(f"{CASES}/{case['id']}", headers=ana).json()
    assert [t["action"] for t in detail["timeline"]] == ["case.created"]


def test_closed_case_is_read_only(client, team):
    ana = team["ana"][0]
    case = _case(client, ana)
    url = f"{CASES}/{case['id']}"
    ev = _add(client, ana, case["id"])["evidence"][0]
    assert client.patch(url, json={"status": "on_hold"}, headers=ana).json()["status"] == "on_hold"
    assert client.patch(url, json={"status": "closed"}, headers=ana).status_code == 422
    closed = client.post(f"{url}/close", json={"summary": "Insider ruled out"}, headers=ana).json()
    assert closed["status"] == "closed" and closed["closing_summary"] == "Insider ruled out" and closed["closed_at"]
    _add(client, ana, case["id"], b"late", expect=409)
    for method, path, body in (("post", "/notes", {"content": "x"}), ("patch", "", {"title": "x"}),
                               ("post", "/close", {"summary": "x"}), ("post", "/members", {"user_id": team["ben"][1]}),
                               ("post", f"/evidence/{ev['id']}/transfer", {"to_user_id": team["ben"][1], "reason": "x"})):
        assert client.request(method, url + path, json=body, headers=ana).status_code == 409, path
    # The rejected upload left nothing behind in the shared list.
    assert len(client.get(f"{API}/forensics/analyses", headers=team["owner"][0]).json()) == 1
    assert client.post(f"{url}/evidence/{ev['id']}/verify", files={"file": ("x", b"evidence bytes")},
                       headers=ana).json()["is_match"]
    assert client.get(CASES, params={"status": "active"}, headers=ana).json() == []
    reopened = client.post(f"{url}/reopen", json={"reason": "New lead"}, headers=ana).json()
    assert reopened["status"] == "open" and reopened["closed_at"] is None
    assert any(e["details"].get("summary") == "Insider ruled out" for e in _log(client, ana, case["id"]))
    assert client.post(f"{url}/reopen", json={"reason": "x"}, headers=ana).status_code == 409


def test_lead_change_incident_link_and_changes_are_logged(client, team):
    ana, mgr = team["ana"][0], team["mgr"][0]
    incident = client.post(f"{API}/incidents", json={"title": "Stolen laptop", "description": "abc", "severity": "high"},
                           headers=ana).json()
    case = _case(client, ana, incident_id=incident["id"])
    assert case["incident"] == {"id": incident["id"], "title": "Stolen laptop"}
    url = f"{CASES}/{case['id']}"
    out = client.patch(url, json={"lead_user_id": team["ben"][1], "title": "Laptop LT-14", "incident_id": None},
                       headers=mgr).json()
    assert out["lead"]["email"] == "fc-ben@example.com" and out["incident"] is None and len(out["members"]) == 2
    assert client.get(url, headers=ana).json()["can_manage"] is False
    assert client.delete(f"{url}/members/{team['ben'][1]}", headers=mgr).status_code == 409
    changes = _log(client, mgr, case["id"])[0]["details"]["changes"]
    assert changes["title"] == ["Laptop theft", "Laptop LT-14"] and set(changes) == {"title", "lead", "incident"}
    before = len(_log(client, mgr, case["id"]))
    client.patch(url, json={"title": "Laptop LT-14"}, headers=mgr)
    assert len(_log(client, mgr, case["id"])) == before  # nothing changed, nothing logged
    for bad in (team["aud"][1], team["vic"][1], str(uuid.uuid4())):
        assert client.patch(url, json={"lead_user_id": bad}, headers=mgr).status_code == 422


def test_notes_events_and_validation(client, team):
    ana = team["ana"][0]
    case = _case(client, ana)
    url = f"{CASES}/{case['id']}"
    client.post(f"{url}/notes", json={"content": "Laptop reported stolen", "event_time": "2026-12-01T08:00:00Z"}, headers=ana)
    items = client.post(f"{url}/notes", json={"content": "Interviewed IT"}, headers=ana).json()["timeline"]
    assert [i["kind"] for i in items] == ["note", "log", "event"]
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    assert client.post(f"{url}/notes", json={"content": "x", "event_time": future}, headers=ana).status_code == 422
    assert client.post(f"{url}/notes", json={"content": "   "}, headers=ana).status_code == 422
    _add(client, ana, case["id"], expect=422, collected_at=future)
    _add(client, ana, case["id"], expect=422, source="  ")
    _add(client, ana, case["id"], b"", expect=422)
    assert client.get(f"{CASES}/not-an-id", headers=ana).status_code == 404
    found = client.get(CASES, params={"q": "laptop"}, headers=ana).json()
    assert len(found) == 1 and client.get(CASES, params={"q": "#1"}, headers=ana).json() == found
    assert client.get(CASES, params={"q": "%"}, headers=ana).json() == []


def test_plan_limit_counts_open_cases(client):
    h = _signup(client, "fc-plan@example.com")
    ids = [_case(client, h)["id"] for _ in range(3)]
    assert client.post(CASES, json={"title": "Fourth"}, headers=h).status_code == 402
    client.post(f"{CASES}/{ids[0]}/close", json={"summary": "Done"}, headers=h)
    assert _case(client, h)["number"] == 4
    assert client.post(f"{CASES}/{ids[0]}/reopen", json={"reason": "x"}, headers=h).status_code == 402


# ---------------------------------------------------------------- tampering

@pytest.fixture
def sealed(client, team, db):
    ana = team["ana"][0]
    case = _case(client, ana)
    _add(client, ana, case["id"])
    client.post(f"{CASES}/{case['id']}/notes", json={"content": "First note"}, headers=ana)
    client.post(f"{CASES}/{case['id']}/notes", json={"content": "Second note"}, headers=ana)
    assert _check(client, ana, case["id"])["ok"]
    return ana, case["id"], db


def test_database_refuses_to_change_the_log(sealed):
    _, _, db = sealed
    for table in ("forensic_custody_log", "forensic_notes"):
        for sql in (f"UPDATE {table} SET organization_id = organization_id", f"DELETE FROM {table}"):
            with pytest.raises(DatabaseError, match="append-only"):
                db.execute(text(sql))
            db.rollback()


@pytest.mark.parametrize("sql,problem", [
    ("UPDATE forensic_custody_log SET actor = 'Someone else' WHERE seq = 2", "Entry 2 was changed"),
    ("UPDATE forensic_custody_log SET details_json = '{}' WHERE seq = 2", "Entry 2 was changed"),
    ("DELETE FROM forensic_custody_log WHERE seq = 2", "missing before number 3"),
    ("DELETE FROM forensic_custody_log WHERE seq = 4", "end of the log"),
    ("UPDATE forensic_notes SET content = 'Edited' WHERE content = 'First note'", "was changed"),
    ("DELETE FROM forensic_notes WHERE content = 'First note'", "1 note(s) in the log no longer exist"),
    ("UPDATE forensics_records SET sha256_hash = 'abc'", "evidence E-1 were changed"),
    ("UPDATE forensic_evidence SET source = 'Elsewhere'", "evidence E-1 were changed"),
    ("DELETE FROM forensic_evidence", "1 evidence item(s) in the log no longer exist"),
])
def test_tampering_is_detected(client, sealed, sql, problem):
    """Someone with full database access removes the protection and edits the data."""
    h, case_id, db = sealed
    for table in ("forensic_custody_log", "forensic_notes"):
        for op in ("update", "delete"):
            db.execute(text(f"DROP TRIGGER {table}_no_{op}"))
    db.execute(text(sql))
    db.commit()
    result = _check(client, h, case_id)
    assert not result["ok"] and any(problem in p for p in result["problems"]), result


def test_recomputing_one_entry_is_not_enough(client, sealed):
    h, case_id, db = sealed
    db.execute(text("DROP TRIGGER forensic_custody_log_no_update"))
    entry = db.query(CustodyEntry).filter(CustodyEntry.seq == 2).one()
    entry.actor = "Someone else"
    entry.entry_hash = custody_log._entry_hash(entry)
    db.commit()
    assert _check(client, h, case_id)["problems"] == ["Entry 3 does not follow the entry before it."]


# ---------------------------------------------------------------- report

def test_report_contents_and_log(client, sealed, monkeypatch):
    h, case_id, db = sealed
    captured = {}
    real = case_report.build_case_report

    def spy(org, by, detail, log, check):
        captured.update(detail=detail, log=log, check=check)
        return real(org, by, detail, log, check)

    monkeypatch.setattr(case_report, "build_case_report", spy)
    r = client.get(f"{CASES}/{case_id}/report.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and r.headers["content-type"] == "application/pdf"
    assert captured["check"]["ok"] and captured["log"]["entries"][0]["action"] == "report.exported"
    assert captured["check"]["head"] == _log(client, h, case_id)[0]["entry_hash"]
    assert db.query(AuditLog).filter(AuditLog.action == "forensics.report_exported").count() == 1


def test_report_survives_hostile_and_long_text(client, team):
    ana = team["ana"][0]
    case = _case(client, ana, title="<b>&\"x\" Дело", description="<img src='file:///etc/passwd'/>" + "long " * 900)
    url = f"{CASES}/{case['id']}"
    _add(client, ana, case["id"], name="отчёт <para>.txt", source="s" * 300, collected_by="c" * 200, description="d" * 2000)
    client.post(f"{url}/notes", json={"content": "n" * 5000}, headers=ana)
    client.patch(url, json={"description": "z" * 5000}, headers=ana)
    client.post(f"{url}/close", json={"summary": "w " * 2500}, headers=ana)
    r = client.get(f"{url}/report.pdf", headers=ana)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert case_report._t("Дело & <x>") == "\\u0414\\u0435\\u043b\\u043e &amp; &lt;x&gt;"


def test_hash_does_not_depend_on_how_the_database_returns_times():
    aware = datetime(2026, 12, 20, 10, 0, 0, 5, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    naive = aware.astimezone(timezone.utc).replace(tzinfo=None)
    assert custody_log.utc_iso(aware) == custody_log.utc_iso(naive) == "2026-12-20T04:30:00.000005+00:00"
    note = ForensicNote(content="x", created_at=aware, author_id=uuid.UUID(int=1))
    first = custody_log.note_digest(note)
    note.created_at = naive
    assert custody_log.note_digest(note) == first
    assert ForensicCase.__table__.c.custody_head.type.length == 64
