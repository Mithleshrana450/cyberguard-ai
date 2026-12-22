"""Phase 4.5: endpoint enrolment, device credentials, telemetry, SIEM forwarding, offline detection."""

import hashlib
from datetime import datetime, timedelta, timezone

from app.core import plans
from app.models.admin import AuditLog
from app.models.endpoint import Device, DeviceSoftware
from app.models.siem import SiemAlert, SiemEvent
from app.services import endpoint_service
from tests.conftest import TestingSessionLocal, set_org_role

PASSWORD = "StrongPass123"


def _signup(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _token(client, h, **kw):
    r = client.post("/api/v1/endpoints/tokens", json={"name": "laptops", **kw}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _mk(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _enroll(client, token, host="ws-01", seed="m1", platform="linux"):
    return client.post("/api/v1/endpoints/agent/enroll", json={
        "token": token, "hostname": host, "machine_key": _mk(seed), "platform": platform,
        "os_name": "Ubuntu", "os_version": "24.04", "arch": "x86_64", "agent_version": "0.1.0"})


def _dev(cred):
    return {"Authorization": f"Bearer {cred}"}


def _iso(minutes_ago=0.0):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_enrolment_token_lifecycle(client):
    h = _signup(client, "ep-owner@example.com")
    t = _token(client, h, max_uses=2, expires_in_hours=24)
    assert t["token"].startswith("cge_") and t["state"] == "active" and t["download_url"]
    listed = client.get("/api/v1/endpoints/tokens", headers=h).json()
    assert listed[0]["id"] == t["id"] and "token" not in listed[0] and "token_hash" not in listed[0]

    r1, r2 = _enroll(client, t["token"], "a", "s1"), _enroll(client, t["token"], "b", "s2")
    assert r1.status_code == 201 and r2.status_code == 201
    assert r1.json()["credential"].startswith("cgd_") and not r1.json()["re_enrolled"]
    used = _enroll(client, t["token"], "c", "s3")
    assert used.status_code == 401
    assert client.get("/api/v1/endpoints/tokens", headers=h).json()[0]["state"] == "used_up"

    t2 = _token(client, h)
    client.delete(f"/api/v1/endpoints/tokens/{t2['id']}", headers=h)
    assert _enroll(client, t2["token"], "d", "s4").status_code == 401
    assert _enroll(client, "cge_nothing_here", "e", "s5").status_code == 401
    assert _enroll(client, t2["token"][:-2] + "xx", "e", "s5").status_code == 401

    t3 = _token(client, h)
    db = TestingSessionLocal()
    from app.models.endpoint import EnrollmentToken
    row = db.query(EnrollmentToken).filter(EnrollmentToken.prefix == t3["prefix"]).first()
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    assert _enroll(client, t3["token"], "f", "s6").status_code == 401
    actions = [a.action for a in db.query(AuditLog)]
    assert actions.count("endpoint.device_enrolled") == 2 and "endpoint.token_revoked" in actions
    db.close()


def test_reenrol_same_machine_rotates_credential(client):
    h = _signup(client, "ep-reenrol@example.com")
    t = _token(client, h)
    first = _enroll(client, t["token"], "ws-01", "same").json()
    second = _enroll(client, t["token"], "ws-01-renamed", "same").json()
    assert second["re_enrolled"] and second["device_id"] == first["device_id"]
    assert client.post("/api/v1/endpoints/agent/heartbeat", json={}, headers=_dev(first["credential"])).status_code == 401
    assert client.post("/api/v1/endpoints/agent/heartbeat", json={}, headers=_dev(second["credential"])).status_code == 200
    devices = client.get("/api/v1/endpoints/devices", headers=h).json()
    assert devices["total"] == 1 and devices["items"][0]["hostname"] == "ws-01-renamed"


def test_heartbeat_inventory_and_detail(client):
    h = _signup(client, "ep-hb@example.com")
    cred = _enroll(client, _token(client, h)["token"]).json()["credential"]
    hb = client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred), json={
        "agent_version": "0.1.1", "cpu_percent": 12.5, "memory_percent": 40, "cpu_count": 8,
        "memory_total_mb": 16000, "uptime_seconds": 3600,
        "ip_addresses": ["10.0.0.5", "fe80::1%eth0", "not-an-ip", "10.0.0.5"],
        "disks": [{"mount": "/", "total_gb": 100, "used_percent": 55.5}],
        "log_sources": [{"name": "linux_auth", "status": "denied", "detail": "/var/log/auth.log: permission denied"}]})
    assert hb.status_code == 200, hb.text
    assert hb.json()["inventory_due"] is True and hb.json()["heartbeat_interval"] == 60

    software = [{"name": "openssl", "version": "3.0.13", "publisher": "Ubuntu"},
                {"name": "OpenSSL", "version": "3.0.13"},  # duplicate (case-insensitive)
                {"name": "curl", "version": "8.5.0"}, {"name": "", "version": "1"}]
    inv = client.post("/api/v1/endpoints/agent/inventory", headers=_dev(cred),
                      json={"hostname": "ws-01", "os_name": "Ubuntu", "cpu_count": 8, "software": software})
    assert inv.json() == {"software_stored": 2}
    hb2 = client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred), json={}).json()
    assert hb2["inventory_due"] is False
    # Re-upload replaces the list.
    client.post("/api/v1/endpoints/agent/inventory", headers=_dev(cred), json={"software": [{"name": "vim"}]})

    d = client.get("/api/v1/endpoints/devices", headers=h).json()["items"][0]
    assert d["status"] == "online" and d["agent_version"] == "0.1.1"
    assert d["last_seen_at"].endswith(("+00:00", "Z"))  # always explicit UTC
    assert d["ip_addresses"] == ["10.0.0.5", "fe80::1"] and d["disks"][0]["mount"] == "/"
    assert d["log_sources"][0]["status"] == "denied" and d["software_count"] == 1
    sw = client.get(f"/api/v1/endpoints/devices/{d['id']}/software", headers=h).json()
    assert [s["name"] for s in sw] == ["vim"]
    assert "credential_hash" not in d and "machine_key" not in d

    bad = client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred), json={"cpu_percent": 900})
    assert bad.status_code == 422
    assert client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred), content=b"{nope").status_code == 422


def test_events_flow_into_siem_with_device_link(client):
    h = _signup(client, "ep-events@example.com")
    cred = _enroll(client, _token(client, h)["token"], host="web-7").json()["credential"]
    lines = [f"{_iso(1)} web-7 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2" for _ in range(10)]
    r = client.post("/api/v1/endpoints/agent/events", headers=_dev(cred), json={"format": "linux_auth", "events": lines})
    assert r.status_code == 200, r.text
    assert r.json()["accepted"] == 10 and r.json()["alerts_created"] >= 1

    win = {"EventID": 4720, "TimeCreated": _iso(0.5), "TargetUserName": "backdoor", "SubjectUserName": "admin"}
    r = client.post("/api/v1/endpoints/agent/events", headers=_dev(cred), json={"format": "windows_security",
                                                                               "events": [win]})
    assert r.json()["accepted"] == 1
    assert client.post("/api/v1/endpoints/agent/events", headers=_dev(cred),
                       json={"format": "cloudtrail", "events": [{}]}).status_code == 422

    device = client.get("/api/v1/endpoints/devices", headers=h).json()["items"][0]
    assert device["events_received"] == 11
    events = client.get(f"/api/v1/endpoints/devices/{device['id']}/events", headers=h).json()
    assert len(events) == 11
    rules = {a["rule_id"] for a in client.get("/api/v1/siem/detections", headers=h).json()["items"]}
    assert {"brute_force", "user_created"} <= rules
    db = TestingSessionLocal()
    win_ev = db.query(SiemEvent).filter(SiemEvent.action == "user_created").one()
    assert win_ev.host == "web-7" and win_ev.source == "agent:web-7"  # host filled from the device
    db.close()
    assert client.get("/api/v1/endpoints/overview", headers=h).json()["events_24h"] == 11


def test_revoke_blocks_agent_and_delete_keeps_events(client):
    h = _signup(client, "ep-revoke@example.com")
    cred = _enroll(client, _token(client, h)["token"]).json()["credential"]
    client.post("/api/v1/endpoints/agent/events", headers=_dev(cred),
                json={"format": "json", "events": [{"message": "x", "event_type": "test"}]})
    dev = client.get("/api/v1/endpoints/devices", headers=h).json()["items"][0]
    assert client.delete(f"/api/v1/endpoints/devices/{dev['id']}", headers=h).status_code == 409
    r = client.post(f"/api/v1/endpoints/devices/{dev['id']}/revoke", headers=h)
    assert r.json()["status"] == "revoked"
    for path in ("heartbeat", "inventory"):
        assert client.post(f"/api/v1/endpoints/agent/{path}", headers=_dev(cred), json={}).status_code == 401
    assert client.get("/api/v1/endpoints/devices", params={"state": "revoked"}, headers=h).json()["total"] == 1
    assert client.delete(f"/api/v1/endpoints/devices/{dev['id']}", headers=h).status_code == 204
    db = TestingSessionLocal()
    assert db.query(Device).count() == 0 and db.query(DeviceSoftware).count() == 0
    ev = db.query(SiemEvent).one()
    assert ev.device_id is None  # evidence kept, link cleared
    assert {"endpoint.device_revoked", "endpoint.device_removed"} <= {a.action for a in db.query(AuditLog)}
    db.close()


def test_tenant_isolation_and_permissions(client):
    ha = _signup(client, "ep-a@example.com")
    hb = _signup(client, "ep-b@example.com")
    cred = _enroll(client, _token(client, ha)["token"]).json()["credential"]
    dev = client.get("/api/v1/endpoints/devices", headers=ha).json()["items"][0]
    for method, path in (("get", f"/api/v1/endpoints/devices/{dev['id']}"),
                         ("get", f"/api/v1/endpoints/devices/{dev['id']}/software"),
                         ("post", f"/api/v1/endpoints/devices/{dev['id']}/revoke"),
                         ("patch", f"/api/v1/endpoints/devices/{dev['id']}")):
        kwargs = {"json": {"display_name": "x"}} if method == "patch" else {}
        assert getattr(client, method)(path, headers=hb, **kwargs).status_code == 404, path
    assert client.get("/api/v1/endpoints/devices", headers=hb).json()["total"] == 0
    # A device credential cannot be used as a user token, nor the reverse.
    assert client.get("/api/v1/endpoints/devices", headers=_dev(cred)).status_code == 401
    assert client.post("/api/v1/endpoints/agent/heartbeat", headers=ha, json={}).status_code == 401

    set_org_role("ep-a@example.com", "security_analyst")
    assert client.get("/api/v1/endpoints/devices", headers=ha).status_code == 200
    assert client.post("/api/v1/endpoints/tokens", json={"name": "x"}, headers=ha).status_code == 403
    assert client.post(f"/api/v1/endpoints/devices/{dev['id']}/revoke", headers=ha).status_code == 403
    set_org_role("ep-a@example.com", "soc_manager")
    assert client.patch(f"/api/v1/endpoints/devices/{dev['id']}", json={"display_name": "Reception PC",
                                                                       "heartbeat_interval": 10},
                        headers=ha).status_code == 422
    r = client.patch(f"/api/v1/endpoints/devices/{dev['id']}", json={"display_name": "Reception PC",
                                                                    "heartbeat_interval": 120}, headers=ha)
    assert r.json()["display_name"] == "Reception PC" and r.json()["heartbeat_interval"] == 120
    hb_resp = client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred), json={}).json()
    assert hb_resp["heartbeat_interval"] == 120
    set_org_role("ep-a@example.com", "viewer")
    assert client.get("/api/v1/endpoints/devices", headers=ha).status_code == 403


def test_device_plan_limit(client, monkeypatch):
    h = _signup(client, "ep-plan@example.com")
    free = plans.PLANS["free"]
    monkeypatch.setitem(plans.PLANS, "free", plans.Plan(**{**free.__dict__, "max_devices": 1}))
    t = _token(client, h)
    assert _enroll(client, t["token"], "a", "p1").status_code == 201
    assert _enroll(client, t["token"], "b", "p2").status_code == 402
    assert _enroll(client, t["token"], "a", "p1").status_code == 201  # re-enrol of the same machine is fine
    usage = client.get("/api/v1/organizations/current/usage", headers=h).json()
    assert usage["usage"]["devices"] == 1 and usage["limits"]["devices"] == 1


def test_offline_detection_alerts_once(client):
    h = _signup(client, "ep-offline@example.com")
    t = _token(client, h)
    _enroll(client, t["token"], "sleepy", "o1")
    cred_ok = _enroll(client, t["token"], "awake", "o2").json()["credential"]
    db = TestingSessionLocal()
    sleepy = db.query(Device).filter(Device.hostname == "sleepy").one()
    sleepy.last_seen_at = datetime.now(timezone.utc) - timedelta(minutes=20)
    db.commit()
    assert endpoint_service.check_offline(db) == 1
    assert endpoint_service.check_offline(db) == 0  # once per offline period
    alert = db.query(SiemAlert).filter(SiemAlert.rule_id == "endpoint_offline").one()
    assert alert.host == "sleepy" and alert.severity == "medium"
    db.close()
    states = {d["hostname"]: d["status"] for d in client.get("/api/v1/endpoints/devices", headers=h).json()["items"]}
    assert states == {"sleepy": "offline", "awake": "online"}
    assert client.get("/api/v1/endpoints/devices", params={"state": "offline"}, headers=h).json()["total"] == 1
    ov = client.get("/api/v1/endpoints/overview", headers=h).json()
    assert (ov["online"], ov["offline"], ov["by_platform"]) == (1, 1, {"linux": 2})

    # Disabled rule -> no alert, but the period is still marked.
    client.patch("/api/v1/siem/rules/endpoint_offline", json={"enabled": False}, headers=h)
    db = TestingSessionLocal()
    awake = db.query(Device).filter(Device.hostname == "awake").one()
    awake.last_seen_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db.commit()
    endpoint_service.check_offline(db)
    assert db.query(SiemAlert).filter(SiemAlert.rule_id == "endpoint_offline").count() == 1
    assert db.query(Device).filter(Device.hostname == "awake").one().offline_alerted_at is not None
    db.close()
    # Coming back clears the flag.
    client.post("/api/v1/endpoints/agent/heartbeat", headers=_dev(cred_ok), json={})
    db = TestingSessionLocal()
    assert db.query(Device).filter(Device.hostname == "awake").one().offline_alerted_at is None
    db.close()


def test_agent_body_limits(client):
    h = _signup(client, "ep-limits@example.com")
    cred = _enroll(client, _token(client, h)["token"]).json()["credential"]
    too_many = {"format": "json", "events": [{"message": "x"}] * 501}
    assert client.post("/api/v1/endpoints/agent/events", headers=_dev(cred), json=too_many).status_code == 422
    big = b'{"software": [' + b",".join(b'{"name": "' + b"a" * 400 + b'"}' for _ in range(3000)) + b"]}"
    r = client.post("/api/v1/endpoints/agent/inventory", headers={**_dev(cred), "Content-Type": "application/json"},
                    content=big)
    assert r.status_code == 413
    assert _enroll(client, "x" * 300, "h", "z").status_code == 422
