"""Phase 4.6b: NetFlow v5/v9/IPFIX decoding, five-minute aggregation, syslog and flow listeners."""

import os
import random
import socket
import struct
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from cyberguard_agent import collector as collector_mod  # noqa: E402
from cyberguard_agent import flows, listeners  # noqa: E402
from cyberguard_agent.client import Client  # noqa: E402
from cyberguard_agent.config import State  # noqa: E402
from test_agent import FakeServer, server  # noqa: E402,F401

SYN, ACK, RST = 0x02, 0x10, 0x04


# --------------------------------------------------------------------------- packet builders

def v5(records, sampling=0):
    hdr = struct.pack("!HHIIIIBBH", 5, len(records), 1000, int(time.time()), 0, 1, 0, 0, sampling)
    body = b"".join(struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton(r["src"]), socket.inet_aton(r["dst"]),
                                b"\0" * 4, 0, 0, r.get("packets", 1), r.get("bytes", 60), 0, 0, r.get("sport", 40000),
                                r.get("dport", 443), 0, r.get("flags", 0), r.get("proto", 6), 0, 0, 0, 0, 0, 0)
                    for r in records)
    return hdr + body


def _pad(b):
    return b + b"\0" * (-len(b) % 4)


V9_FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (1, 4), (2, 4)]


def v9(flowsets, source_id=7):
    body = b"".join(flowsets)
    return struct.pack("!HHIIII", 9, len(flowsets), 1000, int(time.time()), 1, source_id) + body


def v9_template(tid=256, fields=V9_FIELDS):
    t = struct.pack("!HH", tid, len(fields)) + b"".join(struct.pack("!HH", *f) for f in fields)
    return struct.pack("!HH", 0, 4 + len(t)) + t


def v9_data(records, tid=256):
    data = b"".join(socket.inet_aton(r["src"]) + socket.inet_aton(r["dst"]) +
                    struct.pack("!HHBBII", r.get("sport", 40000), r.get("dport", 443), r.get("proto", 6),
                                r.get("flags", 0), r.get("bytes", 60), r.get("packets", 1)) for r in records)
    data = _pad(data)
    return struct.pack("!HH", tid, 4 + len(data)) + data


def v9_sampling(interval, tid=257):
    tpl = struct.pack("!HHH", tid, 4, 8) + struct.pack("!HHHHHH", 1, 4, 34, 4, 35, 1)
    opts = struct.pack("!HH", 1, 4 + len(_pad(tpl))) + _pad(tpl)
    rec = _pad(struct.pack("!IIB", 0, interval, 2))
    return opts, struct.pack("!HH", tid, 4 + len(rec)) + rec


def ipfix(sets, odid=1):
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body), int(time.time()), 1, odid) + body


def ipfix_template(tid=300):
    fields = struct.pack("!HH", 27, 16) + struct.pack("!HH", 28, 16) + struct.pack("!HH", 7, 2) + \
        struct.pack("!HH", 11, 2) + struct.pack("!HH", 4, 1) + struct.pack("!HH", 1, 8) + struct.pack("!HH", 2, 8) + \
        struct.pack("!HHI", 0x8000 | 100, 4, 9) + struct.pack("!HH", 82, 65535)
    t = struct.pack("!HH", tid, 9) + fields
    return struct.pack("!HH", 2, 4 + len(t)) + t


def ipfix_data(rows, tid=300):
    data = b""
    for src, dst, sport, dport, proto, nbytes, pkts, ifname in rows:
        name = ifname.encode()
        data += socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + \
            struct.pack("!HHBQQ", sport, dport, proto, nbytes, pkts) + b"\xde\xad\xbe\xef" + bytes([len(name)]) + name
    return struct.pack("!HH", tid, 4 + len(data)) + data


# --------------------------------------------------------------------------- decoding

def test_v5_decode_and_sampling():
    pkt = v5([{"src": "10.0.0.5", "dst": "93.184.216.34", "bytes": 1500, "packets": 3, "dport": 443, "flags": SYN},
              {"src": "93.184.216.34", "dst": "10.0.0.5", "bytes": 9000, "packets": 7, "sport": 443, "dport": 51000,
               "proto": 6}], sampling=(1 << 14) | 100)
    recs, sampling = flows.decode(pkt, "192.168.1.1", flows.Templates())
    assert sampling == 100 and len(recs) == 2
    assert recs[0] == {"src": "10.0.0.5", "dst": "93.184.216.34", "packets": 3, "bytes": 1500, "sport": 40000,
                       "dport": 443, "flags": SYN, "proto": 6, "flows": 1}
    assert flows.decode(v5([recs[0] | {}]), "x", flows.Templates())[1] is None


def test_v9_templates_options_and_per_exporter_cache():
    t = flows.Templates()
    rec = {"src": "10.0.0.5", "dst": "8.8.8.8", "dport": 53, "proto": 17, "bytes": 80, "packets": 1}
    # Data before its template is skipped (not guessed).
    assert flows.decode(v9([v9_data([rec])]), "192.168.1.1", t) == ([], None)
    opts, sampled = v9_sampling(64)
    recs, sampling = flows.decode(v9([v9_template(), opts, v9_data([rec, rec]), sampled]), "192.168.1.1", t)
    assert sampling == 64 and len(recs) == 2 and recs[0]["dst"] == "8.8.8.8" and recs[0]["proto"] == 17
    # The template is remembered for this exporter and source id only.
    assert len(flows.decode(v9([v9_data([rec])]), "192.168.1.1", t)[0]) == 1
    assert flows.decode(v9([v9_data([rec])]), "192.168.1.2", t)[0] == []
    assert flows.decode(v9([v9_data([rec])], source_id=8), "192.168.1.1", t)[0] == []


def test_ipfix_ipv6_enterprise_and_variable_length_fields():
    t = flows.Templates()
    rows = [("2001:db8::5", "2606:4700::1111", 51000, 443, 6, 123456789012, 90000, "eth0"),
            ("fd00::7", "2001:db8::9", 53000, 53, 17, 100, 1, "a-much-longer-interface-name")]
    recs, _ = flows.decode(ipfix([ipfix_template(), ipfix_data(rows)]), "10.0.0.1", t)
    assert [(r["src"], r["dst"], r["dport"], r["bytes"], r["packets"]) for r in recs] == [
        ("2001:db8::5", "2606:4700::1111", 443, 123456789012, 90000), ("fd00::7", "2001:db8::9", 53, 100, 1)]
    # Template withdrawal.
    withdraw = struct.pack("!HH", 2, 8) + struct.pack("!HH", 300, 0)
    flows.decode(ipfix([withdraw]), "10.0.0.1", t)
    assert flows.decode(ipfix([ipfix_data(rows)]), "10.0.0.1", t)[0] == []


def test_ipfix_rfc5477_sampling_as_softflowd_sends_it():
    """softflowd -v 10 -s 2: options template 256 = selectorId, time, packetInterval 1, packetSpace 1, algorithm."""
    t = flows.Templates()
    tpl = struct.pack("!HHH", 256, 6, 1) + b"".join(struct.pack("!HH", *f) for f in (
        (143, 4), (160, 8), (305, 4), (306, 4), (304, 2), (82, 16)))
    opts = struct.pack("!HH", 3, 4 + len(tpl)) + tpl
    rec = struct.pack("!IQIIH", 1, 0, 1, 1, 1) + b"eth1".ljust(16, b"\0")
    data = struct.pack("!HH", 256, 4 + len(rec)) + rec
    flows_tpl = ipfix_template()
    row = ipfix_data([("fd00::1", "2001:db8::1", 40000, 443, 6, 100, 1, "x")])
    recs, sampling = flows.decode(ipfix([opts, data, flows_tpl, row]), "10.0.0.1", t)
    assert sampling == 2 and len(recs) == 1


@pytest.mark.parametrize("rec,rate", [
    ({34: 100}, 100), ({50: 64}, 64), ({34: 1}, None), ({305: 1, 306: 1}, 2), ({305: 1, 306: 99}, 100),
    ({305: 10, 306: 0}, None), ({305: 1}, None), ({309: 1, 310: 1000}, 1000), ({309: 5, 310: 5}, None),
    ({34: 10**9}, flows.MAX_SAMPLING), ({}, None),
])
def test_sampling_rate(rec, rate):
    assert flows.sampling_rate(rec) == rate


@pytest.mark.parametrize("pkt", [
    b"", b"\x00\x05", struct.pack("!H", 7) + b"\0" * 30,                         # too short / unknown version
    v5([{"src": "1.1.1.1", "dst": "2.2.2.2"}])[:-10],                             # truncated v5 record
    struct.pack("!HHIIIIBBH", 5, 31, 0, 0, 0, 0, 0, 0, 0) + b"\0" * 48 * 31,      # too many v5 records
    struct.pack("!HHIII", 10, 9999, 0, 0, 0),                                     # IPFIX length beyond packet
    v9([struct.pack("!HH", 0, 2)]),                                               # set length < 4
    v9([struct.pack("!HH", 0, 400)]),                                             # set beyond packet
    v9([struct.pack("!HH", 0, 12) + struct.pack("!HH", 256, 0) + b"\0" * 4]),     # zero-field template is padding
    v9([struct.pack("!HH", 0, 12) + struct.pack("!HHHH", 256, 1, 8, 0)]),         # zero-length field
    v9([struct.pack("!HH", 0, 12) + struct.pack("!HH", 256, 500) + b"\0" * 4]),   # too many fields
])
def test_malformed_packets_never_crash(pkt):
    try:
        recs, _ = flows.decode(pkt, "10.0.0.1", flows.Templates())
        assert recs == []
    except flows.FlowError:
        pass


def test_random_bytes_fuzz():
    rnd = random.Random(1234)
    t = flows.Templates()
    flows.decode(v9([v9_template()]), "10.0.0.1", t)
    flows.decode(ipfix([ipfix_template()]), "10.0.0.1", t)
    good = [v9([v9_data([{"src": "10.0.0.1", "dst": "10.0.0.2"}])]), ipfix([ipfix_data(
        [("fd00::1", "fd00::2", 1, 2, 6, 3, 4, "x")])]), v5([{"src": "10.0.0.1", "dst": "10.0.0.2"}])]
    for _ in range(3000):
        base = bytearray(rnd.choice(good))
        for _ in range(rnd.randint(1, 8)):
            base[rnd.randrange(len(base))] = rnd.randrange(256)
        if rnd.random() < 0.3:
            base = base[:rnd.randrange(len(base))]
        try:
            flows.decode(bytes(base), "10.0.0.1", t)
        except (flows.FlowError, ValueError, OSError):
            pass


def test_template_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(flows, "MAX_TEMPLATES", 3)
    t = flows.Templates()
    for i in range(10):
        flows.decode(v9([v9_template(tid=256 + i)]), "10.0.0.1", t)
    assert len(t.items) == 3


# --------------------------------------------------------------------------- aggregation

def _flow(src, dst, sport=40000, dport=443, proto=6, nbytes=100, packets=2, flags=None):
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto, "bytes": nbytes,
            "packets": packets, "flows": 1, "flags": flags}


def test_service_port():
    assert flows.service_port(40000, 443, 6) == 443
    assert flows.service_port(443, 51000, 6) == 443          # reply flow
    assert flows.service_port(51000, 8080, 6) == 8080
    assert flows.service_port(123, 123, 17) == 123
    assert flows.service_port(0, 0, 1) is None               # ICMP has no port


def test_bucket_directions_records_external_and_outbound():
    b = flows.Bucket(0)
    b.add(_flow("10.0.0.5", "93.184.216.34", nbytes=50_000))
    b.add(_flow("93.184.216.34", "10.0.0.5", sport=443, dport=51000, nbytes=900_000))
    b.add(_flow("10.0.0.5", "10.0.0.9", dport=445, nbytes=1000))
    b.add(_flow("8.8.8.8", "1.1.1.1", nbytes=7))
    b.add(_flow("10.0.0.6", "203.0.113.5", dport=22, nbytes=10_000))
    s = b.summary("src-1")
    assert s["totals"] == {"bytes_in": 900_000, "bytes_out": 60_000, "bytes_internal": 1000, "bytes_external": 7,
                           "packets": 10, "flows": 5, "conversations": 5}
    assert s["records"][0] == {"src_ip": "93.184.216.34", "dst_ip": "10.0.0.5", "dst_port": 443, "protocol": 6,
                               "bytes": 900_000, "packets": 2, "flows": 1}
    ext = {e["ip"]: e for e in s["external_ips"]}
    assert set(ext) == {"93.184.216.34", "203.0.113.5"}  # traffic between two external hosts is not attributed
    assert ext["93.184.216.34"] == {"ip": "93.184.216.34", "bytes": 950_000, "flows": 2, "peers": ["10.0.0.5"],
                                    "ports": [443]}
    out = {o["src_ip"]: o for o in s["outbound"]}
    assert out["10.0.0.5"] == {"src_ip": "10.0.0.5", "bytes": 50_000, "top_dst": "93.184.216.34",
                               "top_dst_bytes": 50_000}
    assert s["start"] == "1970-01-01T00:00:00+00:00" and "sampling_interval" not in s


def test_scan_detection_counts_probes_not_replies():
    b = flows.Bucket(0)
    for port in range(1, 41):  # SYN scan of 40 ports
        b.add(_flow("10.0.0.66", "10.0.0.9", sport=55555, dport=port, packets=1, flags=SYN))
        # The target's RST/ACK replies go to one port of the scanner: not probes.
        b.add(_flow("10.0.0.9", "10.0.0.66", sport=port, dport=55555 + port, packets=1, flags=RST | ACK))
    for host in range(1, 61):  # horizontal sweep on port 22, flags unknown (sampled exporters)
        b.add(_flow("198.51.100.9", f"10.1.0.{host}", sport=60000, dport=22, packets=1))
    for host in range(1, 61):  # many replies from a DNS server: replies from a well-known port, not probes
        b.add(_flow("10.0.0.53", f"10.2.0.{host}", sport=53, dport=40000 + host, proto=17, packets=1))
    for port in range(1, 41):  # a real session with lots of packets is not a probe
        b.add(_flow("10.0.0.70", "10.0.0.9", dport=port, packets=50, flags=SYN | ACK))
    scanners = {s["src_ip"]: s for s in b.summary("x")["scanners"]}
    assert set(scanners) == {"10.0.0.66", "198.51.100.9"}
    assert scanners["10.0.0.66"]["max_ports_one_host"] == 40 and scanners["10.0.0.66"]["target_host"] == "10.0.0.9"
    assert scanners["198.51.100.9"]["max_hosts_one_port"] == 60 and scanners["198.51.100.9"]["target_port"] == 22


def test_bucket_limits(monkeypatch):
    monkeypatch.setattr(flows, "MAX_CONVERSATIONS", 5)
    monkeypatch.setattr(flows, "MAX_TRACKED_EXTERNAL", 3)
    b = flows.Bucket(0)
    for i in range(10):
        b.add(_flow("10.0.0.5", f"93.184.216.{i}", nbytes=10))
    s = b.summary("x")
    assert s["totals"]["bytes_out"] == 100  # totals stay exact
    assert s["totals"]["conversations"] == 5 and s["dropped"] == 5 and len(s["external_ips"]) == 3


def test_aggregator_rotation_and_retry_queue():
    now = [1_000_000.0]
    agg = flows.Aggregator(clock=lambda: now[0])
    agg.add("a", [_flow("10.0.0.1", "8.8.8.8")], 50)
    agg.rotate()
    assert agg.take() == []
    now[0] += 300
    agg.add("a", [_flow("10.0.0.1", "8.8.8.8")], None)  # new period: the old bucket closes
    ready = agg.take()
    assert len(ready) == 1 and ready[0]["sampling_interval"] == 50
    assert ready[0]["start"] == time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(999_900))
    agg.put_back(ready * 30)
    assert len(agg.take()) == 24  # bounded while the server is unreachable


# --------------------------------------------------------------------------- listeners

def _free_port(kind=socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_allowlist_picks_the_most_specific_source():
    a = listeners.Allowlist([{"id": "wide", "address": "10.0.0.0/16"}, {"id": "fw", "address": "10.0.5.1/32"}])
    assert a.match("10.0.5.1")["id"] == "fw" and a.match("10.0.9.9")["id"] == "wide"
    assert a.match("::ffff:10.0.5.1")["id"] == "fw" and a.match("192.168.0.1") is None and a.match("bogus") is None


def test_syslog_listener_udp_tcp_framing_and_sender_check():
    port = _free_port()
    lst = listeners.SyslogListener(port, [{"id": "s1", "address": "127.0.0.1", "format": "auto"}])
    lst.start()
    try:
        assert lst.error is None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"<4>Dec 22 10:00:00 fw kernel: [UFW BLOCK] SRC=1.2.3.4 DST=10.0.0.1 PROTO=TCP DPT=22\n",
                     ("127.0.0.1", port))
            u.sendto(b"line one\nline two", ("127.0.0.1", port))
        with socket.create_connection(("127.0.0.1", port)) as t:
            t.sendall(b"plain newline frame\n")
            framed = b"<13>octet counted, with a\nnewline inside"
            t.sendall(str(len(framed)).encode() + b" " + framed + b"next\x00")
        assert _wait(lambda: len(lst.queue) >= 6)
        msgs, dropped = lst.take()
        lines = [m["line"] for m in msgs]
        assert lines[0].startswith("<4>Dec 22") and "line one" in lines and "line two" in lines
        assert "plain newline frame" in lines and framed.decode() in lines and "next" in lines
        assert all(m["source_id"] == "s1" and m["sender"] == "127.0.0.1" for m in msgs) and dropped == {}
        # A sender that is not registered is dropped before parsing; TCP connections are closed.
        lst.set_sources([{"id": "s2", "address": "10.9.9.9", "format": "auto"}])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"spoofed?", ("127.0.0.1", port))
        with socket.create_connection(("127.0.0.1", port)) as t:
            t.settimeout(2)
            assert t.recv(10) == b""
        assert _wait(lambda: lst.rejected >= 2) and not lst.queue
    finally:
        lst.stop()


def test_syslog_rate_limit_and_queue_bound(monkeypatch):
    monkeypatch.setattr(listeners, "RATE_BURST", 10)
    monkeypatch.setattr(listeners, "RATE_PER_SECOND", 0.001)
    lst = listeners.SyslogListener(0, [{"id": "s1", "address": "10.0.0.0/24"}])
    accepted = sum(lst.accept_line("10.0.0.1", f"msg {i}".encode()) for i in range(25))
    assert accepted == 10 and lst.dropped == {"s1": 15}
    msgs, dropped = lst.take(limit=4)
    assert len(msgs) == 4 and dropped == {"s1": 15}
    lst.put_back(msgs, dropped)
    assert len(lst.queue) == 10 and lst.dropped == {"s1": 15}
    long = lst.accept_line("10.0.0.2", b"x" * 20000)
    assert long and len(lst.queue[-1]["line"]) == listeners.MAX_LINE


def test_listener_reports_port_in_use():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
        busy.bind(("0.0.0.0", 0))
        port = busy.getsockname()[1]
        lst = listeners.FlowListener(port, [{"id": "f", "address": "127.0.0.1"}], flows.Aggregator())
        lst.start()
        try:
            assert lst.error and f"UDP port {port}" in lst.error
        finally:
            lst.stop()
    # The syslog listener fails as a whole when its TCP port is taken.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("0.0.0.0", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        lst = listeners.SyslogListener(port, [{"id": "s", "address": "127.0.0.1"}])
        lst.start()
        try:
            assert lst.error and f"port {port}" in lst.error and not lst.threads
        finally:
            lst.stop()


def test_collector_forwards_syslog_and_flow_summaries(server, tmp_path):
    sys_port, flow_port = _free_port(), _free_port()
    while flow_port == sys_port:
        flow_port = _free_port()

    def default(name, body):
        if name == "config":
            return {"enabled": True, "monitors": [], "discovery": [],
                    "syslog": {"port": sys_port, "sources": [{"id": "fw", "address": "127.0.0.1", "format": "pfsense"},
                                                             {"id": "bad", "address": "not-an-ip"}]},
                    "flow": {"port": flow_port, "exporters": [{"id": "rt", "address": "127.0.0.0/8"}]}}
        if name == "syslog":
            return {"accepted": len(body["messages"]), "rejected": 0}
        return {"accepted": 1}

    server.default = default
    col = collector_mod.Collector(Client(server.url, "cgd_x_y"), State(tmp_path))
    try:
        col.refresh()
        assert col.syslog and col.flow and col.syslog.port == sys_port and col.flow.port == flow_port
        first = [r for r in server.requests if r[0] == "config"][0][1]
        assert first["listeners"] == {"syslog": None, "flow": None} and first["agent_version"] == "0.3.0"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"<134>Dec 22 10:00:00 pf filterlog[1]: 5,,,1,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,"
                     b"203.0.113.4,10.0.0.20,40000,3389,0", ("127.0.0.1", sys_port))
            u.sendto(v5([{"src": "10.0.0.5", "dst": "93.184.216.34", "bytes": 4242}]), ("127.0.0.1", flow_port))
        assert _wait(lambda: col.syslog.queue and col.aggregator.current)
        assert col.flush_syslog() == 1
        col.aggregator.rotate(force=True)
        assert col.flush_flows() == 1
        sent = {name: body for name, body, _ in server.requests}
        assert sent["syslog"]["messages"][0]["source_id"] == "fw" and "3389" in sent["syslog"]["messages"][0]["line"]
        bucket = sent["flows"]["buckets"][0]
        assert bucket["source_id"] == "rt" and bucket["totals"]["bytes_out"] == 4242
        assert bucket["records"][0]["dst_ip"] == "93.184.216.34"

        # Server unreachable: flow summaries are kept for the next attempt.
        server.responses["flows"] = [(503, {})]
        col.aggregator.add("rt", [_flow("10.0.0.5", "8.8.8.8")], None)
        col.aggregator.rotate(force=True)
        with pytest.raises(Exception):
            col.flush_flows()
        assert len(col.aggregator.ready) == 1

        # The server removes all sources: listeners stop.
        server.default = lambda name, body: {"enabled": True, "monitors": [], "discovery": []} if name == "config" \
            else {"accepted": 1}
        col.refresh()
        assert col.syslog is None and col.flow is None
    finally:
        col.stop_listeners()
