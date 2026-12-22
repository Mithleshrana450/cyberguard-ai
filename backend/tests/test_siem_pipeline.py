"""Phase 4.3: SIEM ingestion, normalization, detection rules and triage."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core import plans
from app.core.config import settings
from app.models.admin import AuditLog
from app.models.incident import Incident
from app.models.siem import SiemAlert, SiemEvent, SiemIngestKey
from app.models.threat_intel import LookupType, ThreatLookup, Verdict
from app.models.user import User
from app.services import siem_pipeline
from app.services.siem_normalize import normalize
from app.services.siem_rules import looks_generated
from tests.conftest import TestingSessionLocal, set_org_role

PASSWORD = "StrongPass123"
NOW = datetime.now(timezone.utc)


def _signup(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _key(client, h, name="web servers"):
    r = client.post("/api/v1/siem/sources", json={"name": name}, headers=h)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['key']}"}, r.json()


def _ingest(client, kh, events, fmt="json", source="test"):
    return client.post("/api/v1/siem/ingest", json={"format": fmt, "source": source, "events": events}, headers=kh)


def _iso(minutes_ago=0.0):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ssh_fail(user, ip, minutes_ago=1.0, host="web1"):
    return f"{_iso(minutes_ago)} {host} sshd[100]: Failed password for {user} from {ip} port 4242 ssh2"


def _ssh_ok(user, ip, minutes_ago=0.5, host="web1"):
    return f"{_iso(minutes_ago)} {host} sshd[101]: Accepted password for {user} from {ip} port 4243 ssh2"


def _detections(client, h, **params):
    r = client.get("/api/v1/siem/detections", params=params, headers=h)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _by_rule(client, h, **params):
    return {a["rule_id"]: a for a in _detections(client, h, **params)}


# ---------------------------------------------------------------- normalizers

def test_normalize_linux_auth_lines():
    e = normalize("linux_auth", "Dec 22 10:01:02 web1 sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2")
    assert (e["category"], e["action"], e["outcome"], e["user_name"], e["src_ip"], e["host"]) == (
        "authentication", "login", "failure", "admin", "203.0.113.9", "web1")
    e = normalize("linux_auth", "Dec 22 10:02:00 web1 usermod[9]: add 'bob' to group 'sudo'")
    assert (e["action"], e["user_name"], e["severity"]) == ("admin_granted", "bob", "high")
    e = normalize("linux_auth", "Dec 22 10:02:00 web1 usermod[9]: add 'bob' to group 'docker'")
    assert e["action"] == "group_member_added"
    e = normalize("linux_auth", "Dec 22 10:03:00 web1 sudo:    alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")
    assert (e["action"], e["user_name"]) == ("privilege_used", "alice")
    with pytest.raises(ValueError):
        normalize("linux_auth", "this is not syslog")


def test_normalize_syslog_without_year_never_lands_in_future():
    received = datetime(2027, 1, 2, 0, 5, tzinfo=timezone.utc)
    e = normalize("linux_auth", "Dec 31 23:59:00 web1 sshd[1]: Accepted publickey for x from 10.0.0.1 port 22 ssh2", received)
    assert e["event_time"].year == 2026


def test_normalize_windows_and_cloudtrail_and_json():
    e = normalize("windows_security", {"System": {"EventID": 4625, "Computer": "DC1",
                                                  "TimeCreated": {"SystemTime": "2026-12-22T10:00:00.1234567Z"}},
                                       "EventData": {"TargetUserName": "bob", "IpAddress": "::ffff:10.0.0.5"}})
    assert (e["outcome"], e["user_name"], e["src_ip"], e["host"]) == ("failure", "bob", "10.0.0.5", "DC1")
    assert normalize("windows_security", {"EventID": 1102})["action"] == "log_cleared"
    assert normalize("windows_security", {"EventID": 4732, "TargetUserName": "Administrators",
                                          "MemberName": "CN=eve"})["action"] == "admin_granted"
    with pytest.raises(ValueError):
        normalize("windows_security", {"nope": 1})

    e = normalize("cloudtrail", {"eventName": "AttachUserPolicy", "userIdentity": {"type": "IAMUser", "userName": "ops"},
                                 "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}})
    assert e["action"] == "admin_granted"
    assert normalize("cloudtrail", {"eventName": "StopLogging", "userIdentity": {"type": "Root"}})["user_name"] == "root"
    e = normalize("cloudtrail", {"eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"},
                                 "sourceIPAddress": "192.0.2.1", "userIdentity": {"userName": "x"}})
    assert (e["action"], e["outcome"]) == ("login", "failure")

    e = normalize("json", {"@timestamp": "2026-12-22T08:00:00Z", "event": {"action": "login", "outcome": "failed"},
                           "user": {"name": "x"}, "source": {"ip": "192.0.2.44"}})
    assert (e["category"], e["outcome"], e["user_name"], e["src_ip"]) == ("authentication", "failure", "x", "192.0.2.44")
    # Garbage IPs and future timestamps are not trusted.
    e = normalize("json", {"src_ip": "not-an-ip", "timestamp": "2099-01-01T00:00:00Z", "message": "m"})
    assert e["src_ip"] is None and e["event_time"] < datetime(2099, 1, 1, tzinfo=timezone.utc)


def test_generated_domain_heuristic():
    assert looks_generated("kq3v9x7zt2mf8w.example")
    assert looks_generated("xjwpqmbzrtyv.net")
    for ok in ("stackoverflowcdn.net", "microsoftonline.com", "cyberguardsecurity.com", "www.googleapis.com",
               "cdn-77823412.akamaized.net", None):
        assert not looks_generated(ok)


# ---------------------------------------------------------------- keys

def test_ingest_key_lifecycle_and_hashing(client):
    h = _signup(client, "keys@example.com")
    kh, created = _key(client, h)
    raw = kh["Authorization"][7:]
    assert raw.startswith("cgk_") and "key" not in client.get("/api/v1/siem/sources", headers=h).json()[0]
    db = TestingSessionLocal()
    row = db.query(SiemIngestKey).first()
    assert raw not in (row.key_hash, row.prefix) and len(row.key_hash) == 64
    assert db.query(AuditLog).filter(AuditLog.action == "siem.ingest_key_created").count() == 1
    db.close()

    r = _ingest(client, kh, [{"message": "hello", "host": "h1"}])
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert client.get("/api/v1/siem/sources", headers=h).json()[0]["last_used_at"] is not None

    for bad in ("", "cgk_nope", raw[:-2] + "xx", "Bearer junk"):
        r = client.post("/api/v1/siem/ingest", json={"events": [{}]}, headers={"Authorization": f"Bearer {bad}"})
        assert r.status_code == 401

    assert client.delete(f"/api/v1/siem/sources/{created['id']}", headers=h).json()["revoked_at"]
    assert _ingest(client, kh, [{"message": "after revoke"}]).status_code == 401
    # The X-CyberGuard-Key header is also accepted.
    kh2, _ = _key(client, h, "second")
    r = client.post("/api/v1/siem/ingest", json={"events": [{"message": "x"}]},
                    headers={"X-CyberGuard-Key": kh2["Authorization"][7:]})
    assert r.status_code == 200


def test_key_plan_limit_and_permissions(client):
    h = _signup(client, "klimit@example.com")
    for i in range(3):
        _key(client, h, f"k{i}")
    assert client.post("/api/v1/siem/sources", json={"name": "k4"}, headers=h).status_code == 402
    usage = client.get("/api/v1/organizations/current/usage", headers=h)
    if usage.status_code == 200:
        assert usage.json()["usage"]["ingest_keys"] == 3

    set_org_role("klimit@example.com", "security_analyst")
    assert client.get("/api/v1/siem/sources", headers=h).status_code == 403
    assert client.post("/api/v1/siem/demo", headers=h).status_code == 403
    assert client.patch("/api/v1/siem/rules/brute_force", json={"enabled": False}, headers=h).status_code == 403
    set_org_role("klimit@example.com", "viewer")
    assert client.get("/api/v1/siem/detections", headers=h).status_code == 403
    assert client.get("/api/v1/siem/logs", headers=h).status_code == 403


# ---------------------------------------------------------------- ingestion

def test_org_comes_from_key_and_tenants_are_isolated(client):
    ha = _signup(client, "orga@example.com")
    hb = _signup(client, "orgb@example.com")
    ka, _ = _key(client, ha)
    other_org = str(uuid.uuid4())
    r = _ingest(client, ka, [{"message": "a-event", "organization_id": other_org, "user": "u1"}])
    assert r.json()["accepted"] == 1
    for i in range(10):
        _ingest(client, ka, [_ssh_fail("root", "203.0.113.5", 2 - i * 0.1)], fmt="linux_auth")

    a_logs = client.get("/api/v1/siem/logs", headers=ha).json()
    assert a_logs["total"] == 11
    assert client.get("/api/v1/siem/logs", headers=hb).json()["total"] == 0
    assert _detections(client, hb) == []
    alert = _detections(client, ha)[0]
    event_id = a_logs["items"][0]["id"]
    assert client.get(f"/api/v1/siem/detections/{alert['id']}", headers=hb).status_code == 404
    assert client.get(f"/api/v1/siem/logs/{event_id}", headers=hb).status_code == 404
    assert client.post(f"/api/v1/siem/detections/{alert['id']}/status", json={"status": "resolved"},
                       headers=hb).status_code == 404
    db = TestingSessionLocal()
    org_a = db.query(SiemIngestKey).first().organization_id
    assert {e.organization_id for e in db.query(SiemEvent)} == {org_a}
    db.close()


def test_batch_limits_bad_records_and_text_body(client):
    h = _signup(client, "batch@example.com")
    kh, _ = _key(client, h)
    r = _ingest(client, kh, [{"message": "x"}] * 501)
    assert r.status_code == 413
    r = _ingest(client, kh, ["Dec 22 10:00:00 web1 sshd[1]: Accepted publickey for a from 10.0.0.1 port 22 ssh2",
                             "garbage line"], fmt="linux_auth")
    body = r.json()
    assert (body["accepted"], body["rejected"]) == (1, 1) and body["errors"][0]["index"] == 1
    assert _ingest(client, kh, [{"x": 1}], fmt="splunk").status_code == 422
    assert client.post("/api/v1/siem/ingest", content=b"{not json", headers={**kh, "Content-Type": "application/json"}
                       ).status_code == 422

    text = "\n".join([_ssh_fail("bob", "198.51.100.1", 1), _ssh_ok("bob", "198.51.100.1", 0.5), ""])
    r = client.post("/api/v1/siem/ingest?format=linux_auth&source=web1", content=text.encode(),
                    headers={**kh, "Content-Type": "text/plain"})
    assert r.status_code == 200 and r.json()["accepted"] == 2
    ndjson = '{"message":"one"}\n{"message":"two"}\nnot-json\n'
    r = client.post("/api/v1/siem/ingest?format=json", content=ndjson.encode(),
                    headers={**kh, "Content-Type": "application/x-ndjson"})
    assert (r.json()["accepted"], r.json()["rejected"]) == (2, 1)

    big = "x" * (1024 * 1024 + 10)
    r = client.post("/api/v1/siem/ingest", content=big.encode(), headers={**kh, "Content-Type": "text/plain"})
    assert r.status_code == 413


def test_daily_ingest_cap(client, monkeypatch):
    h = _signup(client, "cap@example.com")
    kh, _ = _key(client, h)
    monkeypatch.setitem(plans.PLANS, "free", plans.Plan("free", "Free", 30, 25, 5, 3, 3, siem_events_per_day=5))
    assert _ingest(client, kh, [{"message": "m"}] * 4).status_code == 200
    r = _ingest(client, kh, [{"message": "m"}] * 2)
    assert r.status_code == 429 and r.headers.get("retry-after")


def test_cloudtrail_records_wrapper(client):
    h = _signup(client, "ct@example.com")
    kh, _ = _key(client, h)
    records = {"Records": [
        {"eventName": "ConsoleLogin", "eventTime": _iso(1), "sourceIPAddress": "192.0.2.1",
         "userIdentity": {"type": "IAMUser", "userName": "ops"}, "responseElements": {"ConsoleLogin": "Success"}},
        {"eventName": "StopLogging", "eventTime": _iso(0.5), "sourceIPAddress": "192.0.2.1",
         "userIdentity": {"type": "IAMUser", "userName": "ops"}, "awsRegion": "us-east-1"},
    ]}
    r = _ingest(client, kh, [records], fmt="cloudtrail")
    assert r.json()["accepted"] == 2
    assert _by_rule(client, h)["log_cleared"]["severity"] == "critical"


# ---------------------------------------------------------------- detection rules

def test_brute_force_threshold_and_dedup(client):
    h = _signup(client, "bf@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [_ssh_fail("root", "203.0.113.9", 3 - i * 0.1) for i in range(9)], fmt="linux_auth")
    assert "brute_force" not in _by_rule(client, h)
    r = _ingest(client, kh, [_ssh_fail("root", "203.0.113.9", 2)], fmt="linux_auth")
    assert r.json()["alerts_created"] == 1
    alert = _by_rule(client, h)["brute_force"]
    assert alert["event_count"] == 10 and alert["src_ip"] == "203.0.113.9" and alert["mitre"] == "T1110.001"
    r = _ingest(client, kh, [_ssh_fail("root", "203.0.113.9", 1.5) for _ in range(5)], fmt="linux_auth")
    assert r.json()["alerts_created"] == 0 and r.json()["alerts_updated"] >= 1
    alerts = [a for a in _detections(client, h) if a["rule_id"] == "brute_force"]
    assert len(alerts) == 1 and alerts[0]["event_count"] == 15
    detail = client.get(f"/api/v1/siem/detections/{alerts[0]['id']}", headers=h).json()
    assert 1 <= len(detail["events"]) <= 20 and "Failed password" in detail["events"][0]["raw"]

    # Failures spread outside the 5-minute window do not trigger.
    _ingest(client, kh, [_ssh_fail("svc", "203.0.113.10", 60 + i * 10) for i in range(12)], fmt="linux_auth")
    assert not [a for a in _detections(client, h) if "203.0.113.10" in a["group_label"]]


def test_password_spray_and_success_after_failures(client):
    h = _signup(client, "spray@example.com")
    kh, _ = _key(client, h)
    users = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
    _ingest(client, kh, [_ssh_fail(u, "198.51.100.23", 5 - i * 0.2) for i, u in enumerate(users)], fmt="linux_auth")
    spray = _by_rule(client, h)["password_spray"]
    assert "198.51.100.23" in spray["group_label"]

    _ingest(client, kh, [_ssh_fail("root", "203.0.113.66", 4 - i * 0.2) for i in range(5)], fmt="linux_auth")
    assert "brute_force_success" not in _by_rule(client, h)
    _ingest(client, kh, [_ssh_ok("root", "203.0.113.66", 2)], fmt="linux_auth")
    hit = _by_rule(client, h)["brute_force_success"]
    assert hit["severity"] == "critical" and hit["user_name"] == "root"


def test_match_rules_admin_user_logclear_dga(client):
    h = _signup(client, "match@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [f"{_iso(2)} web1 useradd[7]: new user: name=svc-x, UID=1002",
                         f"{_iso(1)} web1 usermod[8]: add 'svc-x' to group 'sudo'"], fmt="linux_auth")
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1", "SubjectUserName": "tmp", "TimeCreated": _iso(1)},
                         {"EventID": 4732, "Computer": "DC1", "TargetUserName": "Domain Admins", "MemberName": "eve",
                          "TimeCreated": _iso(1)}], fmt="windows_security")
    _ingest(client, kh, [{"category": "dns", "query": "kq3v9x7zt2mf8w.example", "src_ip": "10.0.0.8"},
                         {"category": "dns", "query": "updates.microsoft.com", "src_ip": "10.0.0.8"}])
    rules = {a["rule_id"]: a for a in _detections(client, h)}
    assert {"user_created", "admin_granted", "log_cleared", "dga_domain"} <= set(rules)
    assert rules["log_cleared"]["severity"] == "critical"
    admin = [a for a in _detections(client, h) if a["rule_id"] == "admin_granted"]
    assert {a["user_name"] for a in admin} == {"svc-x", "eve"}
    dga = [a for a in _detections(client, h) if a["rule_id"] == "dga_domain"]
    assert len(dga) == 1 and "kq3v9x7zt2mf8w.example" in dga[0]["group_label"]


def test_ioc_rule_uses_only_this_orgs_indicator_store(client):
    ha = _signup(client, "ioca@example.com")
    hb = _signup(client, "iocb@example.com")
    db = TestingSessionLocal()
    from app.models.organization import OrganizationMember
    from app.models.threat_intel import Ioc
    from app.services.ioc_service import value_key

    def org_of(email):
        u = db.query(User).filter(User.email == email).first()
        return db.query(OrganizationMember).filter(OrganizationMember.user_id == u.id).first().organization_id

    org_a, org_b = org_of("ioca@example.com"), org_of("iocb@example.com")
    past = datetime.now(timezone.utc) - timedelta(days=1)

    def add(org, t, value, verdict, watch=False, expires=None, tags=""):
        db.add(Ioc(organization_id=org, ioc_type=LookupType(t), value=value, value_key=value_key(t, value),
                   verdict=verdict, source="manual", on_watchlist=watch, expires_at=expires, tags=tags))

    add(org_b, "ip", "192.0.2.200", Verdict.MALICIOUS)                 # other tenant
    add(org_a, "domain", "evil.example", Verdict.MALICIOUS, tags="apt-x")
    add(org_a, "ip", "192.0.2.201", Verdict.CLEAN, watch=True)          # allowlisted: never alerts
    add(org_a, "ip", "192.0.2.202", Verdict.MALICIOUS, expires=past)    # expired
    add(org_a, "ip", "192.0.2.203", Verdict.SUSPICIOUS)                 # suspicious, not watched
    add(org_a, "ip", "192.0.2.204", Verdict.SUSPICIOUS, watch=True)     # watched -> medium
    db.commit()
    db.close()

    ka, _ = _key(client, ha)
    _ingest(client, ka, [{"src_ip": "192.0.2.200", "message": "b's indicator"},
                         {"src_ip": "192.0.2.201", "message": "allowlisted"},
                         {"src_ip": "192.0.2.202", "message": "expired"},
                         {"src_ip": "192.0.2.203", "message": "suspicious"},
                         {"dst_ip": "192.0.2.204", "message": "watched"},
                         {"category": "dns", "query": "cdn.evil.example", "src_ip": "10.0.0.2"},
                         {"category": "dns", "query": "notevil.example", "src_ip": "10.0.0.2"}])
    iocs = {a["group_label"]: a for a in _detections(client, ha) if a["rule_id"] == "ioc_match"}
    assert set(iocs) == {"indicator=evil.example", "indicator=192.0.2.204"}
    assert iocs["indicator=evil.example"]["severity"] == "high"
    assert iocs["indicator=192.0.2.204"]["severity"] == "medium"
    detail = client.get(f"/api/v1/siem/detections/{iocs['indicator=evil.example']['id']}", headers=ha).json()
    assert "apt-x" in detail["description"] and "subdomain" in detail["description"]
    db = TestingSessionLocal()
    hit = db.query(Ioc).filter(Ioc.value == "evil.example").first()
    assert hit.hit_count == 1 and hit.last_hit_at is not None
    db.close()


def test_disabled_rule_does_not_fire(client):
    h = _signup(client, "rules@example.com")
    kh, _ = _key(client, h)
    assert client.patch("/api/v1/siem/rules/log_cleared", json={"enabled": False}, headers=h).status_code == 204
    assert client.patch("/api/v1/siem/rules/nope", json={"enabled": False}, headers=h).status_code == 404
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    assert "log_cleared" not in _by_rule(client, h)
    rules = {r["id"]: r for r in client.get("/api/v1/siem/rules", headers=h).json()}
    assert rules["log_cleared"]["enabled"] is False and rules["brute_force"]["enabled"] is True
    client.patch("/api/v1/siem/rules/log_cleared", json={"enabled": True}, headers=h)
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    assert "log_cleared" in _by_rule(client, h)
    rules = {r["id"]: r for r in client.get("/api/v1/siem/rules", headers=h).json()}
    assert rules["log_cleared"]["alerts_7d"] == 1


# ---------------------------------------------------------------- triage

def test_alert_triage_workflow_and_incident(client):
    h = _signup(client, "triage@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    alert = _by_rule(client, h)["log_cleared"]
    url = f"/api/v1/siem/detections/{alert['id']}"

    assert client.post(f"{url}/status", json={"status": "new"}, headers=h).status_code == 409
    assert client.post(f"{url}/status", json={"status": "false_positive", "note": "no"}, headers=h).status_code == 422
    r = client.post(f"{url}/status", json={"status": "acknowledged"}, headers=h)
    assert r.json()["status"] == "acknowledged"

    r = client.post(f"{url}/incident", headers=h)
    assert r.status_code == 201
    incident_id = r.json()["incident_id"]
    assert client.post(f"{url}/incident", headers=h).status_code == 409
    db = TestingSessionLocal()
    inc = db.query(Incident).filter(Incident.id == uuid.UUID(incident_id)).first()
    assert inc.source_type == "siem_alert" and inc.source_id == alert["id"] and inc.severity.value == "critical"
    db.close()

    r = client.post(f"{url}/status", json={"status": "resolved", "note": "rotated creds"}, headers=h)
    assert r.json()["status"] == "resolved" and r.json()["resolved_at"]
    assert client.post(f"{url}/status", json={"status": "acknowledged"}, headers=h).status_code == 409
    assert alert["id"] not in [a["id"] for a in _detections(client, h)]
    assert alert["id"] in [a["id"] for a in _detections(client, h, view="closed")]
    # A new hit after resolution opens a fresh alert rather than silently reopening.
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    assert len([a for a in _detections(client, h, view="all") if a["rule_id"] == "log_cleared"]) == 2

    db = TestingSessionLocal()
    actions = {a.action for a in db.query(AuditLog)}
    assert {"siem.alert_status_changed", "siem.alert_escalated"} <= actions
    db.close()


def test_incident_responder_can_triage_not_manage(client):
    h = _signup(client, "ir@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    alert = _by_rule(client, h)["log_cleared"]
    set_org_role("ir@example.com", "incident_responder")
    r = client.post(f"/api/v1/siem/detections/{alert['id']}/status",
                    json={"status": "false_positive", "note": "planned maintenance"}, headers=h)
    assert r.status_code == 200
    assert client.post("/api/v1/siem/sources", json={"name": "x"}, headers=h).status_code == 403
    set_org_role("ir@example.com", "auditor")
    assert client.get("/api/v1/siem/detections", headers=h).status_code == 200
    assert client.post(f"/api/v1/siem/detections/{alert['id']}/status", json={"status": "new"},
                       headers=h).status_code == 403


# ---------------------------------------------------------------- logs, demo, retention

def test_log_search_filters(client):
    h = _signup(client, "search@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [_ssh_fail("alice", "10.0.0.1", 3), _ssh_ok("bob", "10.0.0.2", 2, host="db1")], fmt="linux_auth")
    _ingest(client, kh, [{"message": "old", "timestamp": _iso(60 * 30)}])
    get = lambda **p: client.get("/api/v1/siem/logs", params=p, headers=h).json()
    assert get()["total"] == 2
    assert get(hours=48)["total"] == 3
    assert get(outcome="failure")["items"][0]["user_name"] == "alice"
    assert get(host="db1")["total"] == 1
    assert get(q="BOB")["total"] == 1
    assert get(category="authentication", src_ip="10.0.0.2")["total"] == 1
    item = get(q="alice")["items"][0]
    assert "raw" not in item
    assert "Failed password" in client.get(f"/api/v1/siem/logs/{item['id']}", headers=h).json()["raw"]


def test_demo_data_flagged_and_blocked_in_production(client, monkeypatch):
    h = _signup(client, "demo@example.com")
    r = client.post("/api/v1/siem/demo", headers=h)
    assert r.status_code == 201 and r.json()["accepted"] > 40 and r.json()["alerts_created"] >= 5
    rules = {a["rule_id"] for a in _detections(client, h)}
    assert {"brute_force", "password_spray", "brute_force_success", "admin_granted", "log_cleared",
            "dga_domain"} <= rules
    assert all(a["is_demo"] for a in _detections(client, h))
    assert _detections(client, h, include_demo=False) == []
    logs = client.get("/api/v1/siem/logs", headers=h).json()
    assert logs["total"] > 40 and all(e["is_demo"] and e["source"].startswith("DEMO DATA") for e in logs["items"])
    ov = client.get("/api/v1/siem/overview", headers=h).json()
    assert ov["has_demo_data"] and ov["events_today"] == 0  # demo never counts toward the plan cap

    # Escalating a demo alert labels the incident.
    a = _detections(client, h)[0]
    inc_id = client.post(f"/api/v1/siem/detections/{a['id']}/incident", headers=h).json()["incident_id"]
    db = TestingSessionLocal()
    assert db.query(Incident).filter(Incident.id == uuid.UUID(inc_id)).first().title.startswith("[DEMO DATA]")
    db.close()

    r = client.delete("/api/v1/siem/demo", headers=h)
    assert r.json()["events_deleted"] > 40
    assert client.get("/api/v1/siem/logs", headers=h).json()["total"] == 0

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    assert client.post("/api/v1/siem/demo", headers=h).status_code == 403


def test_demo_and_real_events_never_share_a_window(client):
    h = _signup(client, "mix@example.com")
    client.post("/api/v1/siem/demo", headers=h)  # 12 demo failures for root from 203.0.113.66
    kh, _ = _key(client, h)
    _ingest(client, kh, [_ssh_fail("root", "203.0.113.66", 1)], fmt="linux_auth")
    real = [a for a in _detections(client, h, include_demo=False)]
    assert real == []


def test_retention_purge_uses_plan(client):
    h = _signup(client, "ret@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [{"message": "keep"}, {"message": "old"}])
    db = TestingSessionLocal()
    old = db.query(SiemEvent).filter(SiemEvent.message == "old").first()
    old.received_at = datetime.now(timezone.utc) - timedelta(days=8)
    db.commit()
    assert siem_pipeline.purge_expired(db) == 1
    assert [e.message for e in db.query(SiemEvent)] == ["keep"]
    db.close()


def test_overview_counts(client):
    h = _signup(client, "ov@example.com")
    kh, _ = _key(client, h)
    _ingest(client, kh, [{"EventID": 1102, "Computer": "DC1"}], fmt="windows_security")
    ov = client.get("/api/v1/siem/overview", headers=h).json()
    assert ov["events_24h"] == 1 and ov["events_24h_by_category"] == {"audit": 1}
    assert ov["open_alerts_by_severity"] == {"critical": 1}
    assert ov["active_sources"] == 1 and ov["events_today"] == 1 and ov["events_per_day_limit"] == 10_000
    assert ov["retention_days"] == 7 and ov["demo_allowed"] is True
