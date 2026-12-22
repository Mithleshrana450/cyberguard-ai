"""Collector mode tests: SNMP codec and client, rates, ping parsing, TCP checks, discovery, collector loop."""

from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cyberguard_agent import collector as collector_mod  # noqa: E402
from cyberguard_agent import netcheck, snmp  # noqa: E402
from cyberguard_agent.client import Client  # noqa: E402
from cyberguard_agent.config import State  # noqa: E402
from test_agent import FakeServer  # noqa: E402

# ---------------------------------------------------------------- a fake SNMP v2c agent


def _uint(tag, n):
    return snmp._tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big"))


def _val(v):
    if isinstance(v, tuple):
        return _uint(*v)
    if isinstance(v, int):
        return snmp.enc_int(v)
    return snmp._tlv(snmp.OCTET_STRING, v.encode())


class FakeSnmpAgent:
    """Answers GET/GETBULK for a dict MIB. Silent on a wrong community, like a real agent."""

    def __init__(self, mib: dict, community=b"s3cret", broken_order=False):
        self.mib = {snmp.parse_oid(k): v for k, v in mib.items()}
        self.community = community
        self.broken_order = broken_order
        self.requests = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            self.requests += 1
            _, msg, _ = snmp._read(data, 0, len(data))
            _, _ver, pos = snmp._read(msg, 0, len(msg))
            _, community, pos = snmp._read(msg, pos, len(msg))
            tag, pdu, _ = snmp._read(msg, pos, len(msg))
            if community != self.community:
                continue
            p = 0
            ints = []
            for _ in range(3):
                _, v, p = snmp._read(pdu, p, len(pdu))
                ints.append(int.from_bytes(v, "big", signed=True))
            _, vbl, _ = snmp._read(pdu, p, len(pdu))
            _, vb, _ = snmp._read(vbl, 0, len(vbl))
            _, oid_raw, _ = snmp._read(vb, 0, len(vb))
            oid = snmp._dec_oid(oid_raw)
            keys = sorted(self.mib)
            if tag == snmp.GET:
                out = []
                p = 0
                while p < len(vbl):
                    _, vb, p = snmp._read(vbl, p, len(vbl))
                    _, raw, _ = snmp._read(vb, 0, len(vb))
                    o = snmp._dec_oid(raw)
                    out.append((o, _val(self.mib[o]) if o in self.mib else snmp._tlv(snmp.NO_SUCH_OBJECT, b"")))
            else:
                after = [k for k in keys if k > oid][: ints[2]]
                if self.broken_order:
                    after = [keys[0]] * 3
                out = [(k, _val(self.mib[k])) for k in after] or [(oid, snmp._tlv(snmp.END_OF_MIB_VIEW, b""))]
            vbs = b"".join(snmp._tlv(snmp.SEQUENCE, snmp.enc_oid(o) + v) for o, v in out)
            body = snmp.enc_int(ints[0]) + snmp.enc_int(0) + snmp.enc_int(0) + snmp._tlv(snmp.SEQUENCE, vbs)
            reply = snmp._tlv(snmp.SEQUENCE, snmp.enc_int(1) + snmp._tlv(snmp.OCTET_STRING, community)
                              + snmp._tlv(snmp.RESPONSE, body))
            self.sock.sendto(reply, addr)

    def close(self):
        self.sock.close()


def _switch_mib(in1=1000, out1=2000, hc=True, uptime=8_640_000, ports=30):
    mib = {snmp.SYS_DESCR: "Test switch\x00", snmp.SYS_UPTIME: (snmp.TIMETICKS, uptime), snmp.SYS_NAME: "core-sw"}
    for i in range(1, ports + 1):  # more rows than one GETBULK page (25)
        base = "1.3.6.1.2.1.2.2.1"
        mib.update({f"{base}.2.{i}": f"GigabitEthernet0/{i}", f"{base}.5.{i}": (snmp.GAUGE32, 1_000_000_000),
                    f"{base}.7.{i}": 1, f"{base}.8.{i}": 1 if i != 3 else 2,
                    f"{base}.10.{i}": (snmp.COUNTER32, in1 if i == 1 else 0),
                    f"{base}.16.{i}": (snmp.COUNTER32, out1 if i == 1 else 0),
                    f"{base}.14.{i}": (snmp.COUNTER32, 0), f"{base}.20.{i}": (snmp.COUNTER32, 0)})
        if hc:
            x = "1.3.6.1.2.1.31.1.1.1"
            mib.update({f"{x}.1.{i}": f"Gi0/{i}", f"{x}.6.{i}": (snmp.COUNTER64, in1 if i == 1 else 0),
                        f"{x}.10.{i}": (snmp.COUNTER64, out1 if i == 1 else 0), f"{x}.15.{i}": (snmp.GAUGE32, 1000),
                        f"{x}.18.{i}": "uplink" if i == 1 else ""})
    return mib


# ---------------------------------------------------------------- SNMP codec


def test_ber_roundtrip_and_read_only():
    for n in (0, 1, 127, 128, 255, 256, -1, -129, 2**31 - 1, -(2**31)):
        tag, v, _ = snmp._read(snmp.enc_int(n), 0, len(snmp.enc_int(n)))
        assert snmp._dec_value(tag, v) == n
    oid = snmp.parse_oid("1.3.6.1.4.1.9.2.1.58.0")
    _, v, _ = snmp._read(snmp.enc_oid(oid), 0, 20)
    assert snmp._dec_oid(v) == oid
    assert snmp._dec_oid(snmp.enc_oid((1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 2**31 - 1))[2:])[-1] == 2**31 - 1
    for bad in ("1", "3.1", "1.40.1", "x.y"):
        with pytest.raises(ValueError):
            snmp.parse_oid(bad)
    with pytest.raises(ValueError):
        snmp.build_request(b"c", 0xA3, 1, [oid])  # SET is never built
    long = snmp._tlv(snmp.OCTET_STRING, b"x" * 300)
    assert snmp._read(long, 0, len(long))[1] == b"x" * 300


@pytest.mark.parametrize("packet", [
    b"", b"\x30", b"\x30\x05\x02\x01", b"\x30\x85\x00\x00\x00\x00\x01", b"\x30\x84\xff\xff\xff\xff",
    b"\x02\x01\x00",  # not a sequence
    snmp._tlv(snmp.SEQUENCE, snmp.enc_int(1) + snmp._tlv(snmp.OCTET_STRING, b"c") + snmp._tlv(snmp.GET, b"")),
])
def test_malformed_replies_are_rejected(packet):
    with pytest.raises(snmp.SnmpError):
        snmp.parse_response(packet)


def test_public_targets_are_refused():
    with pytest.raises(snmp.SnmpError, match="private"):
        snmp.SnmpClient("8.8.8.8", "public")


def test_poll_interfaces_against_fake_agent():
    agent = FakeSnmpAgent(_switch_mib())
    try:
        client = snmp.SnmpClient("127.0.0.1", "s3cret", agent.port, timeout=1)
        data = snmp.poll_interfaces(client)
        assert data["sys_name"] == "core-sw" and data["sys_descr"] == "Test switch"
        assert data["sys_uptime_seconds"] == 86_400 and len(data["interfaces"]) == 30
        i1, i3 = data["interfaces"][1], data["interfaces"][3]
        assert (i1["name"], i1["alias"], i1["speed_bps"], i1["bits64"]) == ("Gi0/1", "uplink", 1_000_000_000, True)
        assert i1["in_octets"] == 1000 and i3["oper_status"] == "down" and i3["admin_status"] == "up"
        # Wrong community: the agent stays silent -> a clear error, no hang.
        with pytest.raises(snmp.SnmpError, match="no response"):
            snmp.SnmpClient("127.0.0.1", "wrong", agent.port, timeout=0.3, retries=0).get([snmp.SYS_NAME])
    finally:
        agent.close()


def test_walk_stops_on_non_increasing_agent():
    agent = FakeSnmpAgent(_switch_mib(ports=2), broken_order=True)
    try:
        client = snmp.SnmpClient("127.0.0.1", "s3cret", agent.port, timeout=1)
        rows = client.walk(snmp.SYS_DESCR.rsplit(".", 1)[0])
        # The first row is valid; the repeated OIDs after it end the walk instead of looping forever.
        assert [oid for oid, _ in rows] == [snmp.parse_oid(snmp.SYS_DESCR)] and client.requests == 1
    finally:
        agent.close()


def test_rates_from_two_polls():
    def poll(inb, outb, bits64=True, uptime=1000, errs=0):
        return {"sys_uptime_seconds": uptime, "interfaces": {1: {
            "name": "Gi0/1", "alias": "", "admin_status": "up", "oper_status": "up", "speed_bps": 1_000_000_000,
            "in_octets": inb, "out_octets": outb, "bits64": bits64, "in_errors": errs, "out_errors": 0}}}

    assert "in_bps" not in snmp.compute_rates(poll(0, 0), None, 0)[0]  # first poll: no rates yet
    r = snmp.compute_rates(poll(1_250_000, 0, errs=6), poll(0, 0), 10)[0]
    assert r["in_bps"] == 1_000_000.0 and r["out_bps"] == 0 and r["in_errors_per_min"] == 36.0
    wrapped = snmp.compute_rates(poll(100, 0, bits64=False), poll(2**32 - 900, 0, bits64=False), 1)[0]
    assert wrapped["in_bps"] == 8000.0  # 32-bit counter wrap
    assert snmp.compute_rates(poll(5, 0), poll(10_000, 0), 1)[0]["in_bps"] is None  # 64-bit reset
    assert "in_bps" not in snmp.compute_rates(poll(5, 0, uptime=10), poll(1, 0, uptime=999), 1)[0]  # reboot
    assert snmp.compute_rates(poll(10**12, 0), poll(0, 0), 1)[0]["in_bps"] is None  # implausible jump


# ---------------------------------------------------------------- ping / tcp / discovery

LINUX = """PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.
64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.412 ms
From 10.0.0.1 icmp_seq=2 Destination Host Unreachable
64 bytes from 10.0.0.1: icmp_seq=3 ttl=64 time=0.388 ms

--- 10.0.0.1 ping statistics ---
3 packets transmitted, 2 received, 33.3333% packet loss, time 2003ms
rtt min/avg/max/mdev = 0.388/0.400/0.412/0.012 ms"""
WINDOWS = """Pinging 10.0.0.1 with 32 bytes of data:
Reply from 10.0.0.1: bytes=32 time=12ms TTL=57
Reply from 10.0.0.1: bytes=32 time<1ms TTL=57
Reply from 10.0.0.9: TTL expired in transit.

Ping statistics for 10.0.0.1:
    Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 1ms, Maximum = 12ms, Average = 6ms"""
GERMAN = """Antwort von 10.0.0.1: Bytes=32 Zeit=3ms TTL=64
Antwort von 10.0.0.1: Bytes=32 Zeit=5ms TTL=64
Antwort von 10.0.0.1: Bytes=32 Zeit=4ms TTL=64
    Minimum = 3ms, Maximum = 5ms, Mittelwert = 4ms"""


def test_ping_parsing_is_locale_independent():
    assert netcheck.parse_ping(LINUX, 3) == (2, [0.412, 0.388])
    assert netcheck.parse_ping(WINDOWS, 3) == (2, [12.0, 1.0])
    assert netcheck.parse_ping(GERMAN, 3) == (3, [3.0, 5.0, 4.0])
    assert netcheck.parse_ping("Request timed out.\nRequest timed out.", 3) == (0, [])


def test_ping_command_is_fixed_and_targets_validated(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        assert "shell" not in kw
        return netcheck.subprocess.CompletedProcess(cmd, 0, LINUX, "")

    monkeypatch.setattr(netcheck.shutil, "which", lambda name: "/usr/bin/ping")
    monkeypatch.setattr(netcheck.sys, "platform", "linux")
    monkeypatch.setattr(netcheck.subprocess, "run", fake_run)
    res = netcheck.ping("10.0.0.1", 1500)
    assert seen["cmd"] == ["/usr/bin/ping", "-n", "-c", "3", "-W", "2", "10.0.0.1"]
    assert res == {"ok": True, "loss_pct": 33.3, "latency_ms": 0.4, "error": None}
    for bad in ("-c 100000 10.0.0.1", "--help", "10.0.0.1;reboot", "a b", "$(id)"):
        with pytest.raises(netcheck.CheckError):
            netcheck.ping(bad)


def test_tcp_check_open_and_refused():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    try:
        ok = netcheck.tcp("127.0.0.1", port, 1000)
        assert ok["ok"] and ok["latency_ms"] >= 0
    finally:
        srv.close()
    closed = netcheck.tcp("127.0.0.1", port, 1000)
    assert not closed["ok"] and closed["error"]


def test_discovery_scope_and_results(monkeypatch):
    for bad in ("8.8.8.0/24", "10.0.0.0/23", "127.0.0.0/24", "169.254.1.0/24", "fd00::/120", "nonsense"):
        with pytest.raises(netcheck.CheckError):
            netcheck.discovery_network(bad)
    probed = []

    def fake_open(ip, port):
        probed.append((ip, port))
        return (ip, port) in {("192.168.5.10", 22), ("192.168.5.10", 443), ("192.168.5.2", 80)}

    monkeypatch.setattr(netcheck, "_port_open", fake_open)
    monkeypatch.setattr(netcheck, "_reverse", lambda ip: "nas.lan" if ip.endswith(".10") else None)
    hosts = netcheck.discover("192.168.5.0/24", [443, 22, 80, 80, 0, 70000])
    assert hosts == [{"ip": "192.168.5.2", "open_ports": [80], "hostname": None},
                     {"ip": "192.168.5.10", "open_ports": [22, 443], "hostname": "nas.lan"}]
    assert len(probed) == 254 * 3 and all(ip.startswith("192.168.5.") for ip, _ in probed)


# ---------------------------------------------------------------- collector loop


@pytest.fixture
def server():
    s = FakeServer()
    yield s
    s.close()


def test_collector_once_runs_checks_and_reports(server, tmp_path):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    agent_snmp = FakeSnmpAgent(_switch_mib(ports=4))
    state = State(tmp_path)
    state.save_snmp_profiles({"lab": {"version": "2c", "community": "s3cret"}})

    def default(name, body):
        if name == "config":
            return {"enabled": True, "discovery": [], "monitors": [
                {"id": "m-tcp", "type": "tcp", "target": "127.0.0.1", "port": port, "interval": 60, "timeout_ms": 1000},
                {"id": "m-snmp", "type": "snmp", "target": "127.0.0.1", "port": agent_snmp.port, "interval": 60,
                 "timeout_ms": 1000, "snmp_profile": "lab"},
                {"id": "m-noprof", "type": "snmp", "target": "127.0.0.1", "port": agent_snmp.port, "interval": 60,
                 "snmp_profile": "missing"},
                {"id": "m-evil", "type": "icmp", "target": "-f 10.0.0.1", "interval": 60},
                {"id": "m-cmd", "type": "shell", "target": "10.0.0.1"},
            ]}
        if name == "results":
            return {"accepted": len(body["results"]), "rejected": 0}
        return {}

    server.default = default
    try:
        col = collector_mod.Collector(Client(server.url, "cgd_x_y"), state)
        out = col.once()
        assert out == {"enabled": True, "checks": 3, "sent": 3, "discovery": 0}
        assert set(col.monitors) == {"m-tcp", "m-snmp", "m-noprof"}  # invalid definitions are ignored
        results = {r["monitor_id"]: r for r in [req for req in server.requests if req[0] == "results"][0][1]["results"]}
        assert results["m-tcp"]["ok"] is True
        snmp_res = results["m-snmp"]
        assert snmp_res["ok"] and snmp_res["snmp"]["sys_name"] == "core-sw" and len(snmp_res["snmp"]["interfaces"]) == 4
        assert "s3cret" not in str(server.requests)  # the community never leaves the collector
        assert not results["m-noprof"]["ok"] and "not configured" in results["m-noprof"]["error"]
        # Second SNMP poll yields rates.
        res2 = col.run_check("m-snmp", col.monitors["m-snmp"])
        assert "in_bps" in res2["snmp"]["interfaces"][0]
    finally:
        listener.close()
        agent_snmp.close()


def test_collector_discovery_and_disabled(server, tmp_path, monkeypatch):
    monkeypatch.setattr(netcheck, "discover", lambda rng, ports, stop=None: [{"ip": "192.168.1.5", "open_ports": [22],
                                                                              "hostname": None}])
    server.default = lambda name, body: (
        {"enabled": True, "monitors": [], "discovery": [{"id": "j-1", "target_range": "192.168.1.0/24", "ports": [22]}]}
        if name == "config" else {"status": "completed"})
    col = collector_mod.Collector(Client(server.url, "cgd_x_y"), State(tmp_path))
    assert col.once()["discovery"] == 1
    disc = [b for n, b, _ in server.requests if n == "discovery"]
    assert disc == [{"job_id": "j-1", "hosts": [{"ip": "192.168.1.5", "open_ports": [22], "hostname": None}]}]

    server.default = lambda name, body: {"enabled": False, "monitors": [], "discovery": []}
    assert col.once() == {"enabled": False, "checks": 0, "sent": 0}


def test_results_kept_when_server_unreachable(tmp_path):
    col = collector_mod.Collector(Client("http://127.0.0.1:9", "cgd_x_y", timeout=1), State(tmp_path))
    col.queue = [{"monitor_id": "m", "checked_at": "now", "ok": True}]
    with pytest.raises(collector_mod.TransientError):
        col.flush()
    assert len(col.queue) == 1  # retried later, not lost
