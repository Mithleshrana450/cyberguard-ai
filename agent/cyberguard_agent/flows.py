"""NetFlow v5 / v9 and IPFIX receiver and five-minute aggregation (collector mode).

Only exporters registered in CyberGuard (by IP or private CIDR) are accepted;
every other packet is dropped before it is decoded. Decoding is bounds-checked:
a malformed or hostile packet raises FlowError and is skipped.

Each five-minute bucket keeps:
  * totals by direction (in, out, internal, external), packets and flows;
  * the top conversations by bytes (src, dst, service port, protocol);
  * external addresses with their traffic (checked server-side against the
    organization's indicator store);
  * probe fan-out per source (scan detection): TCP flows with SYN and no ACK,
    or small non-reply flows when flags are unknown;
  * outbound bytes per internal host.

Flows are counted in the bucket in which the collector receives them. Values
are reported as exported: when the exporter samples, its sampling rate is sent
along instead of scaling the numbers.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import threading
import time

log = logging.getLogger("cyberguard_agent")

BUCKET_SECONDS = 300
TOP_RECORDS = 100
MAX_EXTERNAL = 5000
MAX_TRACKED_EXTERNAL = 20000
MAX_CONVERSATIONS = 100_000
MAX_FANOUT_ENTRIES = 500_000
MAX_SCANNERS = 50
MAX_OUTBOUND = 50
MAX_TEMPLATES = 2048
MAX_TEMPLATE_FIELDS = 128
MAX_RECORDS_PER_PACKET = 2000
SCAN_MIN_REPORT = 10
PROBE_MAX_PACKETS = 3
PORT_PROTOCOLS = (6, 17, 132)
SYN, ACK = 0x02, 0x10

INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128"))


class FlowError(ValueError):
    pass


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in n for n in INTERNAL_NETWORKS if n.version == addr.version)


def service_port(sport: int, dport: int, proto: int) -> int | None:
    """The service side of a conversation: a reply from port 443 to 51234 counts as port 443."""
    if proto not in PORT_PROTOCOLS:
        return None
    if sport and dport:
        if sport < 1024 <= dport:
            return sport
        if dport < 1024 <= sport:
            return dport
        if sport >= 1024 and dport >= 1024:
            return min(sport, dport)
    return dport or None


# --------------------------------------------------------------------------- decoding

_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
_V9_HEADER = struct.Struct("!HHIIII")
_IPFIX_HEADER = struct.Struct("!HHIII")
_SET = struct.Struct("!HH")

# Information elements used (same numbers in NetFlow v9 and IPFIX).
F_BYTES, F_PACKETS, F_FLOWS, F_PROTO, F_FLAGS = 1, 2, 3, 4, 6
F_SPORT, F_SRC4, F_DPORT, F_DST4, F_SRC6, F_DST6 = 7, 8, 11, 12, 27, 28
# Sampling, from options records: 34/50 samplingInterval (1 in N); RFC 5477 systematic count-based
# samplingPacketInterval (305, packets taken) + samplingPacketSpace (306, packets skipped); random
# n-out-of-N samplingSize (309) + samplingPopulation (310).
F_SAMPLING_INTERVAL = (34, 50)
MAX_SAMPLING = 1_000_000


def sampling_rate(rec: dict) -> int | None:
    """'1 in N' from an options record, or None when it carries no (or no meaningful) sampling."""
    rate = 0.0
    for f in F_SAMPLING_INTERVAL:
        if rec.get(f, 0) > 1:
            rate = rec[f]
            break
    else:
        taken, skipped = rec.get(305, 0), rec.get(306, 0)
        size, population = rec.get(309, 0), rec.get(310, 0)
        if taken and skipped:
            rate = (taken + skipped) / taken
        elif size and population > size:
            rate = population / size
    rate = round(rate)
    return min(rate, MAX_SAMPLING) if rate > 1 else None


class Templates:
    """Template cache, keyed by (exporter, observation domain / source id, template id)."""

    def __init__(self):
        self.items: dict[tuple, tuple[bool, list[tuple[int, int]]]] = {}

    def put(self, key: tuple, is_options: bool, fields: list[tuple[int, int]]) -> None:
        if key not in self.items and len(self.items) >= MAX_TEMPLATES:
            self.items.pop(next(iter(self.items)))
        self.items[key] = (is_options, fields)

    def get(self, key: tuple):
        return self.items.get(key)


def _uint(b: bytes) -> int:
    return int.from_bytes(b, "big")


def decode(packet: bytes, exporter: str, templates: Templates) -> tuple[list[dict], int | None]:
    """Return (flows, sampling interval or None). Raises FlowError on malformed input."""
    if len(packet) < 4:
        raise FlowError("packet too short")
    version = struct.unpack_from("!H", packet)[0]
    if version == 5:
        return _decode_v5(packet)
    if version == 9:
        return _decode_templated(packet, exporter, templates, ipfix=False)
    if version == 10:
        return _decode_templated(packet, exporter, templates, ipfix=True)
    raise FlowError(f"unsupported NetFlow version {version}")


def _decode_v5(packet: bytes) -> tuple[list[dict], int | None]:
    if len(packet) < _V5_HEADER.size:
        raise FlowError("short v5 header")
    _, count, *_rest, sampling = _V5_HEADER.unpack_from(packet)
    if not 1 <= count <= 30 or len(packet) < _V5_HEADER.size + count * _V5_RECORD.size:
        raise FlowError("bad v5 record count")
    flows = []
    for i in range(count):
        r = _V5_RECORD.unpack_from(packet, _V5_HEADER.size + i * _V5_RECORD.size)
        flows.append({"src": socket.inet_ntoa(r[0]), "dst": socket.inet_ntoa(r[1]), "packets": r[5], "bytes": r[6],
                      "sport": r[9], "dport": r[10], "flags": r[12], "proto": r[13], "flows": 1})
    interval = sampling & 0x3FFF
    return flows, interval if interval > 1 else None


def _fields(data: bytes, pos: int, end: int, count: int, ipfix: bool) -> tuple[list[tuple[int, int]], int]:
    if not 0 < count <= MAX_TEMPLATE_FIELDS:
        raise FlowError("bad template field count")
    out = []
    for _ in range(count):
        if pos + 4 > end:
            raise FlowError("truncated template")
        ie, length = struct.unpack_from("!HH", data, pos)
        pos += 4
        if ipfix and ie & 0x8000:
            if pos + 4 > end:
                raise FlowError("truncated enterprise field")
            pos += 4
            ie = -1  # enterprise-specific: skipped
        if length == 0 or (length > 1024 and not (ipfix and length == 65535)):
            raise FlowError("bad field length")
        out.append((ie, length))
    return out, pos


def _decode_templated(packet: bytes, exporter: str, templates: Templates, ipfix: bool) -> tuple[list[dict], int | None]:
    header = _IPFIX_HEADER if ipfix else _V9_HEADER
    if len(packet) < header.size:
        raise FlowError("short header")
    h = header.unpack_from(packet)
    if ipfix:
        total, domain = h[1], h[4]
        if not header.size <= total <= len(packet):
            raise FlowError("bad IPFIX length")
        end = total
    else:
        domain, end = h[5], len(packet)
    template_set, options_set = (2, 3) if ipfix else (0, 1)
    pos = header.size
    flows: list[dict] = []
    sampling = None
    while pos + 4 <= end:
        set_id, length = _SET.unpack_from(packet, pos)
        if length < 4 or pos + length > end:
            raise FlowError("bad set length")
        body, set_end = pos + 4, pos + length
        if set_id == template_set:
            p = body
            while p + 4 <= set_end:
                tid, count = struct.unpack_from("!HH", packet, p)
                if tid < 256:
                    break  # padding
                if count == 0:  # IPFIX template withdrawal
                    templates.items.pop((exporter, domain, tid), None)
                    p += 4
                    continue
                fields, p = _fields(packet, p + 4, set_end, count, ipfix)
                templates.put((exporter, domain, tid), False, fields)
        elif set_id == options_set:
            p = body
            while p + 6 <= set_end:
                if ipfix:
                    tid, count, _scope = struct.unpack_from("!HHH", packet, p)
                    if tid < 256:
                        break
                    fields, p = _fields(packet, p + 6, set_end, count, ipfix)
                else:
                    tid, scope_len, opt_len = struct.unpack_from("!HHH", packet, p)
                    if tid < 256 or scope_len % 4 or opt_len % 4:
                        break
                    fields, p = _fields(packet, p + 6, set_end, (scope_len + opt_len) // 4, ipfix)
                templates.put((exporter, domain, tid), True, fields)
        elif set_id >= 256:
            tpl = templates.get((exporter, domain, set_id))
            if tpl is not None:
                is_options, fields = tpl
                p = body
                while p < set_end and len(flows) < MAX_RECORDS_PER_PACKET:
                    rec, p2 = _record(packet, p, set_end, fields)
                    if rec is None or p2 <= p:
                        break
                    p = p2
                    if is_options:
                        sampling = sampling_rate(rec) or sampling
                    else:
                        flow = _flow(rec)
                        if flow:
                            flows.append(flow)
        pos = set_end
    return flows, sampling


def _record(data: bytes, pos: int, end: int, fields: list[tuple[int, int]]):
    rec: dict[int, object] = {}
    for ie, length in fields:
        if length == 65535:  # IPFIX variable length
            if pos + 1 > end:
                return None, pos
            length = data[pos]
            pos += 1
            if length == 255:
                if pos + 2 > end:
                    return None, pos
                length = struct.unpack_from("!H", data, pos)[0]
                pos += 2
        if pos + length > end:
            return None, pos  # remaining bytes are set padding
        raw = data[pos:pos + length]
        pos += length
        if ie in (F_SRC4, F_DST4):
            if length == 4:
                rec[ie] = socket.inet_ntoa(raw)
        elif ie in (F_SRC6, F_DST6):
            if length == 16:
                rec[ie] = str(ipaddress.IPv6Address(raw))
        elif ie > 0 and length <= 8:
            rec[ie] = _uint(raw)
    return rec, pos


def _flow(rec: dict) -> dict | None:
    src = rec.get(F_SRC4) or rec.get(F_SRC6)
    dst = rec.get(F_DST4) or rec.get(F_DST6)
    if not src or not dst:
        return None
    return {"src": src, "dst": dst, "bytes": int(rec.get(F_BYTES, 0)), "packets": int(rec.get(F_PACKETS, 0)),
            "flows": max(1, int(rec.get(F_FLOWS, 1) or 1)), "proto": int(rec.get(F_PROTO, 0)) & 0xFF,
            "sport": int(rec.get(F_SPORT, 0)) & 0xFFFF, "dport": int(rec.get(F_DPORT, 0)) & 0xFFFF,
            "flags": rec.get(F_FLAGS)}


# --------------------------------------------------------------------------- aggregation

def bucket_start(ts: float) -> int:
    return int(ts) // BUCKET_SECONDS * BUCKET_SECONDS


class Bucket:
    def __init__(self, start: int):
        self.start = start
        self.totals = {"bytes_in": 0, "bytes_out": 0, "bytes_internal": 0, "bytes_external": 0, "packets": 0,
                       "flows": 0}
        self.convs: dict[tuple, list[int]] = {}
        self.external: dict[str, list] = {}
        self.fan_hosts: dict[str, dict[str, set]] = {}   # src -> dst -> ports
        self.fan_ports: dict[str, dict[int, set]] = {}   # src -> port -> dsts
        self.fan_flows: dict[str, int] = {}
        self.fan_entries = 0
        self.outbound: dict[str, list] = {}               # src -> [bytes, {dst: bytes}]
        self.dropped = 0
        self.sampling: int | None = None

    def add(self, f: dict) -> None:
        src, dst, proto = f["src"], f["dst"], f["proto"]
        size, pkts, nflows = f["bytes"], f["packets"], f["flows"]
        s_int, d_int = is_internal(src), is_internal(dst)
        direction = "internal" if s_int and d_int else "out" if s_int else "in" if d_int else "external"
        self.totals[f"bytes_{direction}"] += size
        self.totals["packets"] += pkts
        self.totals["flows"] += nflows
        port = service_port(f["sport"], f["dport"], proto)
        key = (src, dst, port, proto)
        conv = self.convs.get(key)
        if conv is None:
            if len(self.convs) >= MAX_CONVERSATIONS:
                self.dropped += 1
            else:
                self.convs[key] = [size, pkts, nflows]
        else:
            conv[0] += size
            conv[1] += pkts
            conv[2] += nflows
        if s_int != d_int:
            ext, peer = (dst, src) if s_int else (src, dst)
            e = self.external.get(ext)
            if e is None and len(self.external) < MAX_TRACKED_EXTERNAL:
                e = self.external[ext] = [0, 0, [], []]
            if e is not None:
                e[0] += size
                e[1] += nflows
                if peer not in e[2] and len(e[2]) < 3:
                    e[2].append(peer)
                if port and port not in e[3] and len(e[3]) < 5:
                    e[3].append(port)
        if s_int and not d_int:
            o = self.outbound.setdefault(src, [0, {}])
            o[0] += size
            if dst in o[1] or len(o[1]) < 64:
                o[1][dst] = o[1].get(dst, 0) + size
        if self._is_probe(f):
            self._fan(src, dst, f["dport"])

    @staticmethod
    def _is_probe(f: dict) -> bool:
        if f["proto"] not in (6, 17) or not f["dport"] or f["packets"] > PROBE_MAX_PACKETS:
            return False
        flags = f.get("flags")
        if f["proto"] == 6 and flags is not None:
            return bool(flags & SYN) and not flags & ACK
        return not (f["sport"] and f["sport"] < 1024 <= f["dport"])  # not a reply from a well-known port

    def _fan(self, src: str, dst: str, dport: int) -> None:
        if self.fan_entries >= MAX_FANOUT_ENTRIES or (src not in self.fan_hosts and len(self.fan_hosts) >= 5000):
            return
        ports = self.fan_hosts.setdefault(src, {}).setdefault(dst, set())
        hosts = self.fan_ports.setdefault(src, {}).setdefault(dport, set())
        before = len(ports) + len(hosts)
        ports.add(dport)
        hosts.add(dst)
        self.fan_entries += len(ports) + len(hosts) - before
        self.fan_flows[src] = self.fan_flows.get(src, 0) + 1

    def summary(self, source_id: str) -> dict:
        top = sorted(self.convs.items(), key=lambda kv: kv[1][0], reverse=True)[:TOP_RECORDS]
        records = [{"src_ip": k[0], "dst_ip": k[1], "dst_port": k[2], "protocol": k[3], "bytes": v[0],
                    "packets": v[1], "flows": v[2]} for k, v in top]
        external = sorted(self.external.items(), key=lambda kv: kv[1][0], reverse=True)[:MAX_EXTERNAL]
        scanners = []
        for src, by_host in self.fan_hosts.items():
            host, ports = max(by_host.items(), key=lambda kv: len(kv[1]))
            port, hosts = max(self.fan_ports[src].items(), key=lambda kv: len(kv[1]))
            if len(ports) >= SCAN_MIN_REPORT or len(hosts) >= SCAN_MIN_REPORT:
                scanners.append({"src_ip": src, "max_ports_one_host": len(ports), "max_hosts_one_port": len(hosts),
                                 "target_host": host, "target_port": port, "flows": self.fan_flows.get(src, 0)})
        scanners.sort(key=lambda s: max(s["max_ports_one_host"], s["max_hosts_one_port"]), reverse=True)
        outbound = []
        for src, (total, dsts) in sorted(self.outbound.items(), key=lambda kv: kv[1][0], reverse=True)[:MAX_OUTBOUND]:
            top_dst = max(dsts.items(), key=lambda kv: kv[1]) if dsts else (None, 0)
            outbound.append({"src_ip": src, "bytes": total, "top_dst": top_dst[0], "top_dst_bytes": top_dst[1]})
        out = {
            "source_id": source_id,
            "start": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(self.start)),
            "totals": {**self.totals, "conversations": len(self.convs)},
            "records": records,
            "external_ips": [{"ip": ip, "bytes": e[0], "flows": e[1], "peers": e[2], "ports": e[3]}
                             for ip, e in external],
            "scanners": scanners[:MAX_SCANNERS],
            "outbound": outbound,
            "dropped": self.dropped,
        }
        if self.sampling:
            out["sampling_interval"] = self.sampling
        return out


class Aggregator:
    """Buckets per exporter; closed buckets wait in `ready` until sent."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.current: dict[str, Bucket] = {}
        self.ready: list[dict] = []
        self.lock = threading.Lock()

    def add(self, source_id: str, flows: list[dict], sampling: int | None) -> None:
        start = bucket_start(self.clock())
        with self.lock:
            b = self.current.get(source_id)
            if b is None or b.start != start:
                if b is not None:
                    self.ready.append(b.summary(source_id))
                b = self.current[source_id] = Bucket(start)
            if sampling:
                b.sampling = max(b.sampling or 0, sampling)
            for f in flows:
                b.add(f)
            del self.ready[:-24]  # keep at most two hours while the server is unreachable

    def rotate(self, force: bool = False) -> None:
        """Close buckets whose five minutes are over (or all of them)."""
        now_start = bucket_start(self.clock())
        with self.lock:
            for sid, b in list(self.current.items()):
                if force or b.start < now_start:
                    self.ready.append(b.summary(sid))
                    del self.current[sid]
            del self.ready[:-24]

    def take(self) -> list[dict]:
        with self.lock:
            out, self.ready = self.ready, []
        return out

    def put_back(self, buckets: list[dict]) -> None:
        with self.lock:
            self.ready = (buckets + self.ready)[-24:]
