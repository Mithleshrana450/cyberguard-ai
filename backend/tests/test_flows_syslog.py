"""Phase 4.6b: firewall syslog and NetFlow/IPFIX summaries received by collectors."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models.admin import AuditLog
from app.models.network import NetworkFlowBucket, NetworkFlowRecord
from app.models.siem import SiemAlert, SiemEvent
from app.services import network_telemetry_service, siem_firewall
from app.services.siem_normalize import normalize
from tests.conftest import TestingSessionLocal, set_org_role
from tests.test_network_monitoring import API, _collector, _signup

NOW = datetime.now(timezone.utc)


def _source(client, h, collector_id, kind="syslog", address="192.168.1.1", **kw):
    r = client.post(f"{API}/network/sources", json={"kind": kind, "collector_id": collector_id, "address": address,
                                                     **kw}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def _syslog(client, agent, *messages, dropped=None, expect=200):
    r = client.post(f"{API}/endpoints/agent/collector/syslog",
                    json={"messages": list(messages), "dropped": dropped or {}}, headers=agent)
    assert r.status_code == expect, r.text
    return r.json()


def _bucket_start(minutes_ago: int = 10) -> datetime:
    t = NOW - timedelta(minutes=minutes_ago)
    return t.replace(minute=t.minute - t.minute % 5, second=0, microsecond=0)


def _bucket(source_id, start=None, **kw):
    return {"source_id": source_id, "start": (start or _bucket_start()).isoformat(),
            "totals": {"bytes_in": 5_000, "bytes_out": 20_000, "bytes_internal": 1_000, "bytes_external": 0,
                       "packets": 40, "flows": 12, "conversations": 3}, **kw}


def _flows(client, agent, *buckets, expect=200):
    r = client.post(f"{API}/endpoints/agent/collector/flows", json={"buckets": list(buckets)}, headers=agent)
    assert r.status_code == expect, r.text
    return r.json()


# ---------------------------------------------------------------- parser

@pytest.mark.parametrize("line,expected", [
    ("<4>Dec 22 10:15:01 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.10 LEN=60 PROTO=TCP "
     "SPT=51515 DPT=22 SYN", ("failure", "203.0.113.9", "192.168.1.10", 22, "tcp", "fw01")),
    ("Dec 22 10:15:01 kernel: ACCEPT-OUT IN= OUT=eth0 SRC=10.0.0.7 DST=1.1.1.1 PROTO=UDP SPT=5353 DPT=53",
     ("success", "10.0.0.7", "1.1.1.1", 53, "udp", None)),
    ("<134>Dec 22 10:15:02 pfsense filterlog[4512]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,"
     "198.51.100.4,192.168.1.20,40000,3389,0,S,123,,64240,,mss",
     ("failure", "198.51.100.4", "192.168.1.20", 3389, "tcp", "pfsense")),
    ('<134>1 2026-12-22T10:15:03Z opnsense filterlog 33 - - 77,,,abc,em0,match,pass,out,6,0x00,0x00000,64,udp,17,'
     '80,2001:db8::5,2606:4700::1111,51000,443,40',
     ("success", "2001:db8::5", "2606:4700::1111", 443, "udp", "opnsense")),
    ('<189>date=2026-12-22 time=11:15:04 devname="FGT60F" type="traffic" subtype="forward" srcip=192.168.1.50 '
     'srcport=55000 dstip=93.184.216.34 dstport=443 proto=6 action="deny" tz="+0100"',
     ("failure", "192.168.1.50", "93.184.216.34", 443, "tcp", "FGT60F")),
    ("<166>Dec 22 2026 10:15:05 asa01 : %ASA-4-106023: Deny tcp src outside:203.0.113.77/40001 dst "
     "inside:192.168.1.5/23 by access-group \"OUTSIDE\" [0x0, 0x0]",
     ("failure", "203.0.113.77", "192.168.1.5", 23, "tcp", "asa01")),
    ("<166>%ASA-6-302013: Built outbound TCP connection 124 for outside:93.184.216.34/443 (93.184.216.34/443) to "
     "inside:192.168.1.81/50001 (203.0.113.1/50001)", ("success", "192.168.1.81", "93.184.216.34", 443, "tcp", None)),
    ("<166>%ASA-4-106100: access-list inside_in denied udp inside/10.1.1.5(5000) -> outside/8.8.8.8(53) hit-cnt 1",
     ("failure", "10.1.1.5", "8.8.8.8", 53, "udp", None)),
])
def test_firewall_formats(line, expected):
    e = normalize("firewall", line, NOW)
    assert (e["category"], e["action"]) == ("network", "connection")
    assert (e["outcome"], e["src_ip"], e["dst_ip"], e["dst_port"], e["protocol"], e["host"]) == expected
    assert e["raw"] == line.strip()


def test_firewall_times_and_unknown_lines():
    forti = normalize("firewall", 'date=2026-12-22 time=11:15:04 devname=x srcip=10.0.0.1 dstip=10.0.0.2 '
                                  'dstport=80 proto=6 action=accept tz="+0100"', NOW)
    assert forti["event_time"] == datetime(2026, 12, 22, 10, 15, 4, tzinfo=timezone.utc)  # 11:15 at +01:00
    other = normalize("firewall", "<13>Dec 22 10:15:06 router01 sshd[99]: an unrelated message", NOW)
    assert (other["category"], other["action"], other["src_ip"], other["dst_port"]) == ("other", "sshd", None, None)
    # An explicit format hint only tries that parser; nothing is guessed when it does not match.
    hinted = normalize("firewall", {"line": "SRC=1.2.3.4 DST=10.0.0.1 PROTO=TCP DPT=22", "format": "fortigate",
                                    "sender": "192.168.1.1"}, NOW)
    assert hinted["category"] == "other" and hinted["host"] == "192.168.1.1"
    with pytest.raises(ValueError):
        normalize("firewall", "   ", NOW)
    with pytest.raises(ValueError):
        siem_firewall.parse({"line": "x", "format": "bogus"}, NOW)
    # Garbage in the port or protocol fields is dropped, not stored.
    bad = normalize("firewall", "SRC=1.2.3.4 DST=10.0.0.1 PROTO=T;CP DPT=99999", NOW)
    assert bad["dst_port"] is None and bad["protocol"] is None


# ---------------------------------------------------------------- sources

def test_sources_validation_config_and_ports(client):
    h = _signup(client, "fw-owner@example.com")
    dev_id, agent = _collector(client, h)
    for address, code in (("8.8.8.8", 422), ("10.0.0.0/8", 422), ("127.0.0.1", 422), ("not-an-ip", 422),
                          ("169.254.1.1", 422)):
        r = client.post(f"{API}/network/sources", json={"kind": "syslog", "collector_id": dev_id,
                                                         "address": address}, headers=h)
        assert r.status_code == code, (address, r.text)
    syslog = _source(client, h, dev_id, address="192.168.1.1/32", name="Edge firewall", syslog_format="pfsense")
    assert syslog["address"] == "192.168.1.1" and syslog["listen_port"] == 5514 and syslog["outbound_alert_mb"] is None
    flow = _source(client, h, dev_id, kind="flow", address="10.20.0.0/24")
    assert flow["outbound_alert_mb"] == 1000 and flow["listen_port"] == 2055 and flow["syslog_format"] == "auto"
    assert client.post(f"{API}/network/sources", json={"kind": "syslog", "collector_id": dev_id,
                                                        "address": "192.168.1.1"}, headers=h).status_code == 409
    # Free plan: 2 sources.
    r = client.post(f"{API}/network/sources", json={"kind": "syslog", "collector_id": dev_id,
                                                     "address": "192.168.1.2"}, headers=h)
    assert r.status_code == 402

    cfg = client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()
    assert cfg["syslog"] == {"port": 5514, "sources": [{"id": syslog["id"], "address": "192.168.1.1",
                                                        "format": "pfsense"}]}
    assert cfg["flow"] == {"port": 2055, "exporters": [{"id": flow["id"], "address": "10.20.0.0/24"}]}

    for body in ({"syslog_port": 514}, {"syslog_port": 2055}, {"flow_port": 70000}):
        assert client.patch(f"{API}/network/collectors/{dev_id}", json=body, headers=h).status_code == 422, body
    r = client.patch(f"{API}/network/collectors/{dev_id}", json={"syslog_port": 6514, "flow_port": 4739}, headers=h)
    assert r.status_code == 200 and (r.json()["collector_syslog_port"], r.json()["collector_flow_port"]) == (6514, 4739)
    assert r.json()["collector_enabled"] and r.json()["sources"] == 2
    cfg = client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()
    assert cfg["syslog"]["port"] == 6514 and cfg["flow"]["port"] == 4739

    client.patch(f"{API}/network/sources/{flow['id']}", json={"enabled": False}, headers=h)
    assert client.post(f"{API}/endpoints/agent/collector/config", json={}, headers=agent).json()["flow"]["exporters"] == []
    db = TestingSessionLocal()
    actions = [a.action for a in db.query(AuditLog)]
    assert actions.count("network.source_created") == 2 and "network.collector_ports" in actions
    assert "network.source_updated" in actions
    db.close()


# ---------------------------------------------------------------- syslog

def _ufw(src, dst, dport, word="BLOCK"):
    # Current time: the log views only show recent events.
    stamp = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    return f"<4>{stamp} fw kernel: [UFW {word}] IN=eth0 OUT= SRC={src} DST={dst} PROTO=TCP SPT=40000 DPT={dport}"


def test_syslog_ingest_sender_checks_and_port_scans(client):
    h = _signup(client, "fw-sys@example.com")
    dev_id, agent = _collector(client, h)
    src = _source(client, h, dev_id, address="192.168.1.0/24", name="Edge")
    ok = {"source_id": src["id"], "sender": "192.168.1.1", "line": _ufw("203.0.113.9", "192.168.1.10", 22)}
    spoofed = {**ok, "sender": "192.168.2.1"}
    unknown = {**ok, "source_id": "00000000-0000-0000-0000-000000000000"}
    res = _syslog(client, agent, ok, spoofed, unknown, dropped={src["id"]: 7})
    assert (res["accepted"], res["rejected"]) == (1, 2)

    db = TestingSessionLocal()
    ev = db.query(SiemEvent).one()
    assert (ev.source, ev.source_type, ev.category, ev.action, ev.outcome) == (
        "syslog:Edge", "firewall", "network", "connection", "failure")
    assert (ev.src_ip, ev.dst_ip, ev.dst_port, ev.protocol, ev.device_id) == (
        "203.0.113.9", "192.168.1.10", 22, "tcp", None)
    db.close()
    s = client.get(f"{API}/network/sources", headers=h).json()[0]
    assert s["received_total"] == 1 and s["dropped_total"] == 7 and "dropped 7" in s["last_error"]
    assert s["last_received_at"] is not None
    # The event is visible in the SIEM log view with its port and protocol.
    logs = client.get(f"{API}/siem/logs", headers=h).json()["items"]
    assert logs[0]["dst_port"] == 22 and logs[0]["protocol"] == "tcp"

    # External scanner: 25 ports in one batch -> one medium alert (repeat traffic merges into it).
    scan = [{**ok, "line": _ufw("198.51.100.7", "192.168.1.10", p)} for p in range(1000, 1030)]
    assert _syslog(client, agent, *scan)["accepted"] == 30
    _syslog(client, agent, *scan[:5])
    # Internal scanner: high-severity rule.
    internal = [{**ok, "line": _ufw("192.168.1.66", "192.168.1.20", p, "ALLOW")} for p in range(20, 50)]
    _syslog(client, agent, *internal)
    # 24 ports is below the threshold.
    few = [{**ok, "line": _ufw("198.51.100.8", "192.168.1.10", p)} for p in range(1, 25)]
    _syslog(client, agent, *few)
    db = TestingSessionLocal()
    alerts = {(a.rule_id, a.src_ip): a for a in db.query(SiemAlert)}
    assert set(alerts) == {("port_scan", "198.51.100.7"), ("internal_port_scan", "192.168.1.66")}
    assert alerts[("port_scan", "198.51.100.7")].severity == "medium"
    assert alerts[("internal_port_scan", "192.168.1.66")].severity == "high"
    assert "distinct dst ports" in alerts[("port_scan", "198.51.100.7")].description
    db.close()

    # Disabled source and collector mode off.
    client.patch(f"{API}/network/sources/{src['id']}", json={"enabled": False}, headers=h)
    assert _syslog(client, agent, ok)["rejected"] == 1
    client.patch(f"{API}/network/collectors/{dev_id}", json={"collector_enabled": False}, headers=h)
    _syslog(client, agent, ok, expect=409)


def test_syslog_rule_can_be_disabled_and_daily_cap(client, monkeypatch):
    from app.core import plans

    h = _signup(client, "fw-cap@example.com")
    dev_id, agent = _collector(client, h)
    src = _source(client, h, dev_id)
    client.patch(f"{API}/siem/rules/port_scan", json={"enabled": False}, headers=h)
    msgs = [{"source_id": src["id"], "sender": "192.168.1.1", "line": _ufw("198.51.100.7", "192.168.1.10", p)}
            for p in range(1000, 1030)]
    _syslog(client, agent, *msgs)
    db = TestingSessionLocal()
    assert db.query(SiemAlert).count() == 0
    db.close()
    monkeypatch.setitem(plans.PLANS, "free", plans.Plan(**{**plans.PLANS["free"].__dict__, "siem_events_per_day": 40}))
    _syslog(client, agent, *msgs[:20], expect=429)
    s = client.get(f"{API}/network/sources", headers=h).json()[0]
    assert s["last_error"] and s["received_total"] == 30


# ---------------------------------------------------------------- flows

def test_flow_buckets_records_and_traffic_views(client):
    h = _signup(client, "flow-owner@example.com")
    dev_id, agent = _collector(client, h)
    src = _source(client, h, dev_id, kind="flow", address="10.0.0.1", name="Core router")
    start = _bucket_start(10)
    b = _bucket(src["id"], start, sampling_interval=100, records=[
        {"src_ip": "10.0.0.5", "dst_ip": "93.184.216.34", "dst_port": 443, "protocol": 6, "bytes": 15000,
         "packets": 20, "flows": 2},
        {"src_ip": "93.184.216.34", "dst_ip": "10.0.0.5", "dst_port": None, "protocol": 6, "bytes": 4000,
         "packets": 10, "flows": 1},
        {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "dst_port": 445, "protocol": 6, "bytes": 1000,
         "packets": 5, "flows": 1}])
    assert _flows(client, agent, b) == {"accepted": 1, "duplicates": 0, "rejected": 0, "events": 0,
                                        "alerts_created": 0}
    assert _flows(client, agent, b)["duplicates"] == 1
    misaligned = _bucket(src["id"], start + timedelta(seconds=30))
    too_old = _bucket(src["id"], _bucket_start(60 * 72))
    wrong_source = _bucket("00000000-0000-0000-0000-000000000000")
    assert _flows(client, agent, misaligned, too_old, wrong_source)["rejected"] == 3
    # Invalid payloads are refused outright.
    bad = _bucket(src["id"], start - timedelta(minutes=5), records=[
        {"src_ip": "x", "dst_ip": "10.0.0.1", "protocol": 6, "bytes": 1, "packets": 1, "flows": 1}])
    _flows(client, agent, bad, expect=422)

    db = TestingSessionLocal()
    recs = {(r.src_ip, r.dst_ip): r.direction for r in db.query(NetworkFlowRecord)}
    assert recs == {("10.0.0.5", "93.184.216.34"): "out", ("93.184.216.34", "10.0.0.5"): "in",
                    ("10.0.0.5", "10.0.0.9"): "internal"}
    db.close()

    t = client.get(f"{API}/network/traffic?hours=1", headers=h).json()
    assert t["totals"]["bytes_out"] == 20_000 and t["buckets"] == 1 and t["sampling_intervals"] == [100]
    assert t["timeline"][0]["bytes_out"] == pytest.approx(20_000 * 8 / 300)
    assert t["top_sources"][0] == {"ip": "10.0.0.5", "bytes": 16000, "flows": 3, "internal": True}
    assert t["top_destinations"][0]["ip"] == "93.184.216.34"
    assert t["top_ports"][0] == {"port": 443, "protocol": "tcp", "bytes": 15000, "flows": 2}
    assert t["coverage_pct"] == pytest.approx(100 * 20000 / 26000, abs=0.1)
    fl = client.get(f"{API}/network/flows?hours=1&port=445", headers=h).json()
    assert len(fl) == 1 and fl[0]["direction"] == "internal"
    assert len(client.get(f"{API}/network/flows?hours=1&ip=93.184.216.34", headers=h).json()) == 2
    src_list = client.get(f"{API}/network/sources?kind=flow", headers=h).json()
    assert src_list[0]["received_total"] == 12 and src_list[0]["sampling_interval"] == 100

    # Another organization sees nothing and cannot use the source id.
    h2 = _signup(client, "flow-other@example.com")
    assert client.get(f"{API}/network/traffic?source_id={src['id']}", headers=h2).status_code == 404
    assert client.get(f"{API}/network/traffic", headers=h2).json()["buckets"] == 0
    assert client.get(f"{API}/network/flows", headers=h2).json() == []
    assert client.patch(f"{API}/network/sources/{src['id']}", json={"enabled": False}, headers=h2).status_code == 404
    dev2, agent2 = _collector(client, h2, host="other-col")
    assert _flows(client, agent2, _bucket(src["id"], start - timedelta(minutes=5)))["rejected"] == 1

    # Deleting the source deletes its flow data.
    assert client.delete(f"{API}/network/sources/{src['id']}", headers=h).status_code == 204
    db = TestingSessionLocal()
    assert db.query(NetworkFlowBucket).count() == 0 and db.query(NetworkFlowRecord).count() == 0
    db.close()


def test_flow_detections_ioc_scan_and_outbound(client):
    h = _signup(client, "flow-detect@example.com")
    dev_id, agent = _collector(client, h)
    src = _source(client, h, dev_id, kind="flow", address="10.0.0.1", outbound_alert_mb=50)
    r = client.post(f"{API}/threat-intel/iocs", json={"value": "203.0.113.66", "verdict": "malicious"}, headers=h)
    assert r.status_code == 201, r.text
    b = _bucket(src["id"], external_ips=[
        {"ip": "203.0.113.66", "bytes": 9000, "flows": 4, "peers": ["10.0.0.5"], "ports": [4444]},
        {"ip": "93.184.216.34", "bytes": 100, "flows": 1, "peers": ["10.0.0.5"], "ports": [443]},
        {"ip": "10.0.0.9", "bytes": 5, "flows": 1}],  # internal addresses are ignored
        scanners=[
            {"src_ip": "10.0.0.66", "max_ports_one_host": 40, "max_hosts_one_port": 1, "target_host": "10.0.0.9",
             "flows": 40},
            {"src_ip": "198.51.100.9", "max_ports_one_host": 1, "max_hosts_one_port": 60, "target_port": 22,
             "flows": 60},
            {"src_ip": "10.0.0.77", "max_ports_one_host": 24, "max_hosts_one_port": 49, "flows": 73}],
        outbound=[{"src_ip": "10.0.0.5", "bytes": 60_000_000, "top_dst": "198.51.100.200", "top_dst_bytes": 59_000_000},
                  {"src_ip": "10.0.0.6", "bytes": 49_000_000},
                  {"src_ip": "93.184.216.34", "bytes": 90_000_000}])  # not internal: ignored
    res = _flows(client, agent, b)
    assert res["events"] == 4 and res["alerts_created"] == 4

    db = TestingSessionLocal()
    alerts = {(a.rule_id, a.src_ip): a for a in db.query(SiemAlert)}
    assert set(alerts) == {("ioc_match", "10.0.0.5"), ("flow_scan", "10.0.0.66"), ("flow_scan", "198.51.100.9"),
                           ("large_outbound_transfer", "10.0.0.5")}
    assert alerts[("flow_scan", "10.0.0.66")].severity == "high"
    assert alerts[("flow_scan", "198.51.100.9")].severity == "medium"
    assert "40 ports of 10.0.0.9" in alerts[("flow_scan", "10.0.0.66")].description
    assert "60.0 MB" in alerts[("large_outbound_transfer", "10.0.0.5")].description
    assert "203.0.113.66" in alerts[("ioc_match", "10.0.0.5")].group_label
    ev = db.query(SiemEvent).filter(SiemEvent.action == "flow").one()
    assert (ev.source, ev.source_type, ev.dst_ip, ev.dst_port) == (
        f"netflow:{src['name']}", "netflow", "203.0.113.66", 4444)
    db.close()

    # Threshold 0 turns the outbound check off.
    client.patch(f"{API}/network/sources/{src['id']}", json={"outbound_alert_mb": 0}, headers=h)
    res = _flows(client, agent, _bucket(src["id"], _bucket_start(20), outbound=b["outbound"]))
    assert res["events"] == 0


def test_permissions_and_retention(client):
    h = _signup(client, "flow-rbac@example.com")
    dev_id, agent = _collector(client, h)
    src = _source(client, h, dev_id, kind="flow", address="10.0.0.1")
    _flows(client, agent, _bucket(src["id"]))
    set_org_role("flow-rbac@example.com", "security_analyst")
    assert client.post(f"{API}/network/sources", json={"kind": "syslog", "collector_id": dev_id,
                                                        "address": "10.0.0.2"}, headers=h).status_code == 403
    assert client.delete(f"{API}/network/sources/{src['id']}", headers=h).status_code == 403
    assert client.patch(f"{API}/network/collectors/{dev_id}", json={"flow_port": 4739}, headers=h).status_code == 403
    assert client.get(f"{API}/network/traffic", headers=h).status_code == 200
    set_org_role("flow-rbac@example.com", "owner")

    db = TestingSessionLocal()
    for row in db.query(NetworkFlowBucket):
        row.bucket_start = row.bucket_start - timedelta(days=8)
    for row in db.query(NetworkFlowRecord):
        row.bucket_start = row.bucket_start - timedelta(days=8)
    db.commit()
    assert network_telemetry_service.purge_expired(db) == 1
    assert db.query(NetworkFlowBucket).count() == 0
    db.close()


# ---------------------------------------------------------------- listener status and HTTPS ingest

def test_listener_errors_reported_by_the_collector(client):
    h = _signup(client, "fw-listen@example.com")
    dev_id, agent = _collector(client, h)
    syslog = _source(client, h, dev_id)
    flow = _source(client, h, dev_id, kind="flow", address="10.20.0.1")
    r = client.post(f"{API}/endpoints/agent/collector/config", headers=agent, json={
        "listeners": {"syslog": "cannot listen for syslog on port 5514: [Errno 98] Address already in use",
                      "flow": None}})
    assert r.status_code == 200
    by_id = {s["id"]: s for s in client.get(f"{API}/network/sources", headers=h).json()}
    assert by_id[syslog["id"]]["last_error"].startswith(network_telemetry_service.LISTENER_PREFIX)
    assert "Address already in use" in by_id[syslog["id"]]["last_error"] and by_id[flow["id"]]["last_error"] is None
    # Fixed on the collector: the error clears. Older agents that send no status leave it alone.
    client.post(f"{API}/endpoints/agent/collector/config", headers=agent, json={"listeners": {"syslog": None}})
    assert client.get(f"{API}/network/sources?kind=syslog", headers=h).json()[0]["last_error"] is None
    assert [s["kind"] for s in client.get(f"{API}/network/sources?kind=flow", headers=h).json()] == ["flow"]
    r = client.post(f"{API}/endpoints/agent/collector/config", headers=agent, json={"listeners": {"syslog": "x" * 5000}})
    assert r.status_code == 422  # bounded


def test_firewall_lines_through_an_ingest_key(client):
    h = _signup(client, "fw-key@example.com")
    raw = client.post(f"{API}/siem/sources", json={"name": "ufw shipper"}, headers=h).json()["key"]
    body = "\n".join([_ufw("203.0.113.7", "10.0.0.5", 22), "", _ufw("203.0.113.7", "10.0.0.5", 23)])
    r = client.post(f"{API}/siem/ingest?format=firewall&source=web-01", content=body.encode(),
                    headers={"Authorization": f"Bearer {raw}", "Content-Type": "text/plain"})
    assert r.status_code == 200 and r.json()["accepted"] == 2, r.text
    logs = client.get(f"{API}/siem/logs?category=network", headers=h).json()["items"]
    assert sorted(e["dst_port"] for e in logs) == [22, 23] and {e["protocol"] for e in logs} == {"tcp"}
    assert {e["src_ip"] for e in logs} == {"203.0.113.7"} and {e["outcome"] for e in logs} == {"failure"}
