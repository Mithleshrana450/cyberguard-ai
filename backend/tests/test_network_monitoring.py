"""Phase 4.6: collectors, network monitors (ICMP/TCP/SNMP), SNMP interfaces, discovery jobs."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

from app.core import plans
from app.models.admin import AuditLog
from app.models.network import NetworkInterfaceSample, NetworkMonitor, NetworkMonitorResult, NetworkScan
from app.models.siem import SiemAlert
from app.services import network_monitor_service
from tests.conftest import TestingSessionLocal, set_org_role

PASSWORD = "StrongPass123"
API = "/api/v1"


def _signup(client, email):
    client.post(f"{API}/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    tok = client.post(f"{API}/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _collector(client, h, host="collector-01", enable=True):
    """Enrol a device (returns its device id and agent headers) and optionally turn collector mode on."""
    token = client.post(f"{API}/endpoints/tokens", json={"name": "t"}, headers=h).json()["token"]
    r = client.post(f"{API}/endpoints/agent/enroll", json={
        "token": token, "hostname": host, "machine_key": hashlib.sha256(host.encode()).hexdigest(),
        "platform": "linux", "os_name": "Debian", "os_version": "12", "arch": "x86_64", "agent_version": "0.2.0"})
    assert r.status_code == 201, r.text
    dev_id, agent = r.json()["device_id"], {"Authorization": f"Bearer {r.json()['credential']}"}
    if enable:
        r = client.patch(f"{API}/network/collectors/{dev_id}", json={"collector_enabled": True}, headers=h)
        assert r.status_code == 200 and r.json()["collector_enabled"], r.text
    return dev_id, agent


def _monitor(client, h, collector_id, **kw):
    body = {"name": "core switch", "check_type": "icmp", "target": "10.0.0.1", "collector_id": collector_id, **kw}
    r = client.post(f"{API}/network/monitors", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _at(seconds_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


def _post(client, agent, *results):
    r = client.post(f"{API}/endpoints/agent/collector/results", json={"results": list(results)}, headers=agent)
    assert r.status_code == 200, r.text
    return r.json()


def test_collector_mode_and_config(client):
    h = _signup(client, "net-owner@example.com")
    dev_id, agent = _collector(client, h, enable=False)
    assert client.post(f"{API}/endpoints/agent/heartbeat", json={}, headers=agent).json()["collector"] is False
    assert client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json() == {
        "enabled": False, "monitors": [], "discovery": []}
    # A monitor needs a device with collector mode on.
    r = client.post(f"{API}/network/monitors", json={"check_type": "icmp", "target": "10.0.0.1",
                                                     "collector_id": dev_id}, headers=h)
    assert r.status_code == 422

    client.patch(f"{API}/network/collectors/{dev_id}", json={"collector_enabled": True}, headers=h)
    assert client.post(f"{API}/endpoints/agent/heartbeat", json={}, headers=agent).json()["collector"] is True
    m = _monitor(client, h, dev_id)
    tcp = _monitor(client, h, dev_id, name="web", check_type="tcp", target="Intranet.Example.LAN", port=443)
    snmp = _monitor(client, h, dev_id, name="sw", check_type="snmp", target="192.168.1.2")
    assert (m["interval_seconds"], m["port"], m["status"]) == (60, None, "pending")
    assert tcp["target"] == "intranet.example.lan" and snmp["port"] == 161 and snmp["snmp_profile"] == "default"
    assert snmp["interval_seconds"] == 300
    _monitor(client, h, dev_id, name="paused", target="10.0.0.9", enabled=False)

    cfg = client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()
    assert cfg["enabled"] and cfg["discovery"] == []
    by_id = {x["id"]: x for x in cfg["monitors"]}
    assert set(by_id) == {m["id"], tcp["id"], snmp["id"]}  # paused monitor is not sent
    assert by_id[snmp["id"]] == {"id": snmp["id"], "type": "snmp", "target": "192.168.1.2", "port": 161,
                                 "interval": 300, "timeout_ms": 2000, "snmp_profile": "default"}
    assert "community" not in json.dumps(cfg)
    cols = client.get(f"{API}/network/collectors", headers=h).json()
    assert cols[0]["collector_enabled"] and cols[0]["monitors"] == 4 and cols[0]["status"] == "online"

    db = TestingSessionLocal()
    actions = [a.action for a in db.query(AuditLog)]
    assert "network.collector_enabled" in actions and actions.count("network.monitor_created") == 4
    db.close()


def test_monitor_validation_and_plan_limit(client, monkeypatch):
    h = _signup(client, "net-valid@example.com")
    dev_id, _ = _collector(client, h)
    bad = [
        {"check_type": "icmp", "target": "-c 1000 10.0.0.1"},     # argument injection into ping
        {"check_type": "icmp", "target": "host name"},
        {"check_type": "icmp", "target": "224.0.0.1"},
        {"check_type": "icmp", "target": "255.255.255.255"},
        {"check_type": "snmp", "target": "8.8.8.8"},               # SNMP only to private addresses
        {"check_type": "tcp", "target": "10.0.0.1"},               # no port
        {"check_type": "icmp", "target": "10.0.0.1", "interval_seconds": 10},
        {"check_type": "snmp", "target": "10.0.0.2", "interval_seconds": 30},
        {"check_type": "snmp", "target": "10.0.0.2", "snmp_profile": "bad profile!"},
        {"check_type": "dns", "target": "10.0.0.1"},
    ]
    for body in bad:
        r = client.post(f"{API}/network/monitors", json={**body, "collector_id": dev_id}, headers=h)
        assert r.status_code == 422, body
    # Public targets are fine for availability checks (e.g. the internet link or a website).
    assert _monitor(client, h, dev_id, name="wan", target="1.1.1.1")["target"] == "1.1.1.1"
    assert _monitor(client, h, dev_id, name="v6", target="[2001:db8::1]")["target"] == "2001:db8::1"

    free = plans.PLANS["free"]
    monkeypatch.setitem(plans.PLANS, "free", plans.Plan(**{**free.__dict__, "max_monitors": 2}))
    r = client.post(f"{API}/network/monitors", json={"check_type": "icmp", "target": "10.0.0.3",
                                                     "collector_id": dev_id}, headers=h)
    assert r.status_code == 402
    usage = client.get(f"{API}/organizations/current/usage", headers=h).json()
    assert usage["usage"]["monitors"] == 2 and usage["limits"]["monitors"] == 2


def test_results_state_machine_and_alerts(client):
    h = _signup(client, "net-state@example.com")
    dev_id, agent = _collector(client, h)
    m = _monitor(client, h, dev_id, latency_warn_ms=100)
    mid = m["id"]

    assert _post(client, agent, {"monitor_id": mid, "checked_at": _at(290), "ok": True, "latency_ms": 4.2,
                                 "loss_pct": 0}) == {"accepted": 1, "rejected": 0}
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "up"
    # Below the failure threshold (3) the monitor stays up.
    _post(client, agent, *[{"monitor_id": mid, "checked_at": _at(280 - i * 10), "ok": False, "error": "timeout"}
                           for i in range(2)])
    got = client.get(f"{API}/network/monitors/{mid}", headers=h).json()
    assert got["status"] == "up" and got["consecutive_failures"] == 2 and got["last_error"] == "timeout"
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(260), "ok": False, "error": "100% loss",
                          "loss_pct": 100})
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(250), "ok": False})
    got = client.get(f"{API}/network/monitors/{mid}", headers=h).json()
    assert got["status"] == "down" and got["consecutive_failures"] == 4
    db = TestingSessionLocal()
    alerts = db.query(SiemAlert).filter(SiemAlert.rule_id == "network_monitor_down").all()
    assert len(alerts) == 1 and alerts[0].severity == "high" and "core switch" in alerts[0].title
    db.close()

    # Duplicate / out-of-order results are ignored; recovery clears the outage.
    assert _post(client, agent, {"monitor_id": mid, "checked_at": _at(275), "ok": True})["rejected"] == 1
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(240), "ok": True, "latency_ms": 250, "loss_pct": 0})
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "degraded"  # > 100 ms
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(230), "ok": True, "latency_ms": 5, "loss_pct": 33.3})
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "degraded"  # packet loss
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(220), "ok": True, "latency_ms": 5, "loss_pct": 0})
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "up"
    # A second outage is a second alert.
    _post(client, agent, *[{"monitor_id": mid, "checked_at": _at(215 - i * 5), "ok": False} for i in range(3)])
    db = TestingSessionLocal()
    assert db.query(SiemAlert).filter(SiemAlert.rule_id == "network_monitor_down").count() == 2
    db.close()

    hist = client.get(f"{API}/network/monitors/{mid}/history", params={"hours": 1}, headers=h).json()
    assert hist["checks"] == 11 and hist["uptime_pct"] == round(100 * 4 / 11, 2) and hist["points"]
    assert client.get(f"{API}/network/monitors", params={"state": "down"}, headers=h).json()[0]["id"] == mid

    # A clock far in the future is clamped to the server time.
    _post(client, agent, {"monitor_id": mid, "checked_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                          "ok": True})
    last = datetime.fromisoformat(client.get(f"{API}/network/monitors/{mid}", headers=h).json()["last_check_at"])
    assert last < datetime.now(timezone.utc) + timedelta(minutes=1)

    # No results for a while -> "stale", never "up".
    db = TestingSessionLocal()
    row = db.get(NetworkMonitor, network_monitor_service.uuid.UUID(mid))
    row.last_check_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db.commit()
    db.close()
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "stale"


def test_disabled_rule_and_collector_off(client):
    h = _signup(client, "net-rule@example.com")
    dev_id, agent = _collector(client, h)
    mid = _monitor(client, h, dev_id, failure_threshold=1)["id"]
    client.patch(f"{API}/siem/rules/network_monitor_down", json={"enabled": False}, headers=h)
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(10), "ok": False})
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "down"
    db = TestingSessionLocal()
    assert db.query(SiemAlert).count() == 0
    db.close()
    client.patch(f"{API}/network/collectors/{dev_id}", json={"collector_enabled": False}, headers=h)
    r = client.post(f"{API}/endpoints/agent/collector/results",
                    json={"results": [{"monitor_id": mid, "checked_at": _at(1), "ok": True}]}, headers=agent)
    assert r.status_code == 409
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).json()["status"] == "no_collector"


def _iface(index, oper="up", admin="up", **kw):
    return {"index": index, "name": f"Gi0/{index}", "alias": "", "admin_status": admin, "oper_status": oper,
            "speed_bps": 1_000_000_000, **kw}


def test_snmp_interfaces_samples_and_watch_alerts(client):
    h = _signup(client, "net-snmp@example.com")
    dev_id, agent = _collector(client, h)
    mid = _monitor(client, h, dev_id, check_type="snmp", target="192.168.1.2")["id"]

    def snmp(at, ifaces, ok=True):
        return _post(client, agent, {"monitor_id": mid, "checked_at": _at(at), "ok": ok, "latency_ms": 3,
                                     "snmp": {"sys_name": "core-sw\x00", "sys_descr": "X" * 900,
                                              "sys_uptime_seconds": 86400, "interfaces": ifaces}})

    snmp(600, [_iface(1), _iface(2), _iface(3, oper="down")])  # first poll: no rates yet
    snmp(300, [_iface(1, in_bps=1.5e6, out_bps=2e5), _iface(2, in_bps=10, out_bps=0), _iface(3, oper="down")])
    got = client.get(f"{API}/network/monitors/{mid}", headers=h).json()
    assert got["sys_name"] == "core-sw" and len(got["sys_descr"]) == 500 and got["sys_uptime_seconds"] == 86400
    ifaces = {i["if_index"]: i for i in client.get(f"{API}/network/monitors/{mid}/interfaces", headers=h).json()}
    assert ifaces[1]["in_bps"] == 1.5e6 and ifaces[3]["oper_status"] == "down"
    samples = client.get(f"{API}/network/interfaces/{ifaces[1]['id']}/samples", headers=h).json()["points"]
    assert len(samples) == 1 and samples[0]["in_bps"] == 1.5e6

    # Watch Gi0/1 and Gi0/3 (already down: no alert just for starting to watch it). Gi0/2 is not watched.
    for idx in (1, 3):
        r = client.patch(f"{API}/network/interfaces/{ifaces[idx]['id']}", json={"alert_on_down": True}, headers=h)
        assert r.json()["alert_on_down"] is True
    snmp(200, [_iface(1, oper="down"), _iface(2, oper="down"), _iface(3, oper="down")])
    snmp(100, [_iface(1, oper="down"), _iface(2, oper="down")])  # interface 3 disappeared
    db = TestingSessionLocal()
    alerts = db.query(SiemAlert).filter(SiemAlert.rule_id == "network_interface_down").all()
    assert len(alerts) == 1 and "Gi0/1" in alerts[0].title
    db.close()
    assert {i["if_index"] for i in client.get(f"{API}/network/monitors/{mid}/interfaces", headers=h).json()} == {1, 2}
    assert client.get(f"{API}/network/overview", headers=h).json()["interfaces_down"] == 1
    # Back up then down again -> second alert.
    snmp(50, [_iface(1), _iface(2)])
    snmp(10, [_iface(1, oper="lowerLayerDown"), _iface(2)])
    db = TestingSessionLocal()
    assert db.query(SiemAlert).filter(SiemAlert.rule_id == "network_interface_down").count() == 2
    db.close()

    # Invalid SNMP payloads are refused as a whole.
    r = client.post(f"{API}/endpoints/agent/collector/results", json={"results": [{
        "monitor_id": mid, "checked_at": _at(1), "ok": True,
        "snmp": {"interfaces": [_iface(1, oper_status="exploded")]}}]}, headers=agent)
    assert r.status_code == 422


def test_discovery_jobs_via_collector(client):
    h = _signup(client, "net-disc@example.com")
    dev_id, agent = _collector(client, h)
    base = {"target_range": "192.168.10.0/24", "collector_id": dev_id}
    assert client.post(f"{API}/network/scan", json=base, headers=h).status_code == 422  # not confirmed
    for rng in ("8.8.8.0/24", "192.168.0.0/23", "127.0.0.0/24", "169.254.0.0/24"):
        r = client.post(f"{API}/network/scan", json={**base, "target_range": rng, "confirm_authorized": True},
                        headers=h)
        assert r.status_code == 403, rng
    r = client.post(f"{API}/network/scan", json={**base, "confirm_authorized": True}, headers=h)
    assert r.status_code == 201 and r.json()["status"] == "pending" and r.json()["hosts_scanned"] == 254
    job = r.json()["id"]

    cfg = client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()
    assert [j["id"] for j in cfg["discovery"]] == [job] and 22 in cfg["discovery"][0]["ports"]
    assert client.get(f"{API}/network/scans/{job}", headers=h).json()["status"] == "running"
    # Claimed once only.
    assert client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()["discovery"] == []

    hosts = [{"ip": "192.168.10.5", "open_ports": [22, 443, 31337], "hostname": "nas.lan"},
             {"ip": "192.168.10.5", "open_ports": [80]},       # duplicate
             {"ip": "10.9.9.9", "open_ports": [22]}]           # outside the authorized range: never stored
    r = client.post(f"{API}/endpoints/agent/collector/discovery", json={"job_id": job, "hosts": hosts}, headers=agent)
    assert r.status_code == 200 and r.json() == {"job_id": job, "status": "completed", "hosts_up": 1}
    detail = client.get(f"{API}/network/scans/{job}", headers=h).json()
    assert [(x["ip_address"], json.loads(x["open_ports_json"])) for x in detail["hosts"]] == [
        ("192.168.10.5", [22, 443])]
    assert detail["completed_at"] and detail["collector_id"] == dev_id
    again = client.post(f"{API}/endpoints/agent/collector/discovery", json={"job_id": job, "hosts": []}, headers=agent)
    assert again.status_code == 409

    # Another device of the same organization cannot answer for this collector.
    other_id, other = _collector(client, h, host="collector-02")
    j2 = client.post(f"{API}/network/scan", json={**base, "confirm_authorized": True}, headers=h).json()["id"]
    client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent)
    assert client.post(f"{API}/endpoints/agent/collector/discovery", json={"job_id": j2, "hosts": []},
                       headers=other).status_code == 404
    # Concurrency cap: 3 queued/running jobs per organization.
    for _ in range(2):
        assert client.post(f"{API}/network/scan", json={**base, "confirm_authorized": True}, headers=h).status_code == 201
    assert client.post(f"{API}/network/scan", json={**base, "confirm_authorized": True}, headers=h).status_code == 429

    db = TestingSessionLocal()
    for s in db.query(NetworkScan).filter(NetworkScan.status.in_(["pending", "running"])):
        s.created_at = datetime.now(timezone.utc) - timedelta(hours=1)
        if s.started_at:
            s.started_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db.commit()
    assert network_monitor_service.fail_stale_discovery(db) == 3
    assert "network.discovery_requested" in [a.action for a in db.query(AuditLog)]
    db.close()
    assert client.get(f"{API}/network/scans/{j2}", headers=h).json()["status"] == "failed"


def test_tenant_isolation_and_permissions(client):
    ha = _signup(client, "net-a@example.com")
    hb = _signup(client, "net-b@example.com")
    dev_a, agent_a = _collector(client, ha)
    dev_b, agent_b = _collector(client, hb, host="b-collector")
    mid = _monitor(client, ha, dev_a)["id"]

    for method, path, body in (("get", f"/network/monitors/{mid}", None), ("patch", f"/network/monitors/{mid}",
                                                                          {"name": "x"}),
                               ("delete", f"/network/monitors/{mid}", None),
                               ("get", f"/network/monitors/{mid}/history", None),
                               ("patch", f"/network/collectors/{dev_a}", {"collector_enabled": False})):
        kwargs = {"json": body} if body else {}
        assert getattr(client, method)(API + path, headers=hb, **kwargs).status_code == 404, path
    assert client.get(f"{API}/network/monitors", headers=hb).json() == []
    assert [c["id"] for c in client.get(f"{API}/network/collectors", headers=hb).json()] == [dev_b]
    # B cannot assign A's collector, nor report results for A's monitor.
    r = client.post(f"{API}/network/monitors", json={"check_type": "icmp", "target": "10.0.0.1",
                                                     "collector_id": dev_a}, headers=hb)
    assert r.status_code == 422
    assert _post(client, agent_b, {"monitor_id": mid, "checked_at": _at(5), "ok": False}) == {
        "accepted": 0, "rejected": 1}
    assert client.get(f"{API}/network/monitors/{mid}", headers=ha).json()["status"] == "pending"
    # A device credential is not a user token.
    assert client.get(f"{API}/network/monitors", headers=agent_a).status_code == 401

    set_org_role("net-a@example.com", "security_analyst")
    assert client.get(f"{API}/network/monitors", headers=ha).status_code == 200
    assert client.patch(f"{API}/network/monitors/{mid}", json={"name": "x"}, headers=ha).status_code == 403
    assert client.patch(f"{API}/network/collectors/{dev_a}", json={"collector_enabled": False},
                        headers=ha).status_code == 403
    set_org_role("net-a@example.com", "soc_manager")
    r = client.patch(f"{API}/network/monitors/{mid}", json={"target": "10.0.0.2", "interval_seconds": 120}, headers=ha)
    assert r.status_code == 200 and r.json()["target"] == "10.0.0.2" and r.json()["status"] == "pending"
    set_org_role("net-a@example.com", "viewer")
    assert client.get(f"{API}/network/monitors", headers=ha).status_code == 403


def test_retention_purge_and_delete(client):
    h = _signup(client, "net-purge@example.com")
    dev_id, agent = _collector(client, h)
    mid = _monitor(client, h, dev_id, check_type="snmp", target="10.1.1.1")["id"]
    _post(client, agent, {"monitor_id": mid, "checked_at": _at(30), "ok": True,
                          "snmp": {"interfaces": [_iface(1, in_bps=5, out_bps=6)]}})
    db = TestingSessionLocal()
    old = datetime.now(timezone.utc) - timedelta(days=8)  # free plan keeps 7 days
    db.query(NetworkMonitorResult).update({NetworkMonitorResult.checked_at: old})
    db.query(NetworkInterfaceSample).update({NetworkInterfaceSample.checked_at: old})
    db.commit()
    assert network_monitor_service.purge_expired(db) == 2
    db.close()
    assert client.delete(f"{API}/network/monitors/{mid}", headers=h).status_code == 204
    assert client.get(f"{API}/network/monitors/{mid}", headers=h).status_code == 404
