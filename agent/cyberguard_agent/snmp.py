"""Minimal SNMP v2c client (standard library only): GET and GETBULK walks of MIB-II.

Read-only by construction: only GetRequest and GetBulkRequest PDUs are ever
built; there is no SET. Replies are parsed with strict bounds checks and are
accepted only from the polled address (connected UDP socket) with the request
id we sent. SNMP v3 is not supported yet.
"""

from __future__ import annotations

import ipaddress
import os
import socket

# ASN.1 / SNMP tags
INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, GETBULK = 0xA0, 0xA1, 0xA2, 0xA5
UNSIGNED = {COUNTER32, GAUGE32, TIMETICKS, COUNTER64}
MAX_PACKET = 65507


class SnmpError(Exception):
    pass


class _Missing:
    """noSuchObject / noSuchInstance / endOfMibView."""

    def __init__(self, tag: int):
        self.tag = tag

    def __repr__(self) -> str:
        return {NO_SUCH_OBJECT: "noSuchObject", NO_SUCH_INSTANCE: "noSuchInstance"}.get(self.tag, "endOfMibView")


# ---------------------------------------------------------------- encoding

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def enc_int(n: int) -> bytes:
    return _tlv(INTEGER, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def parse_oid(text: str) -> tuple[int, ...]:
    arcs = tuple(int(x) for x in text.strip(".").split("."))
    if len(arcs) < 2 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39) or any(a < 0 for a in arcs):
        raise ValueError(f"invalid OID {text!r}")
    return arcs


def enc_oid(arcs: tuple[int, ...]) -> bytes:
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return _tlv(OID, bytes(out))


def build_request(community: bytes, pdu_tag: int, request_id: int, oids: list[tuple[int, ...]],
                  non_repeaters: int = 0, max_repetitions: int = 0) -> bytes:
    if pdu_tag not in (GET, GETNEXT, GETBULK):
        raise ValueError("only read requests are supported")
    varbinds = b"".join(_tlv(SEQUENCE, enc_oid(o) + _tlv(NULL, b"")) for o in oids)
    pdu = enc_int(request_id) + enc_int(non_repeaters) + enc_int(max_repetitions) + _tlv(SEQUENCE, varbinds)
    return _tlv(SEQUENCE, enc_int(1) + _tlv(OCTET_STRING, community) + _tlv(pdu_tag, pdu))


# ---------------------------------------------------------------- decoding

def _read(data: bytes, pos: int, end: int) -> tuple[int, bytes, int]:
    if pos + 2 > end:
        raise SnmpError("truncated packet")
    tag = data[pos]
    first = data[pos + 1]
    pos += 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            raise SnmpError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = first
    if pos + length > end:
        raise SnmpError("length beyond packet")
    return tag, data[pos:pos + length], pos + length


def _dec_oid(value: bytes) -> tuple[int, ...]:
    if not value or len(value) > 512:
        raise SnmpError("bad OID")
    first = value[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    arc = 0
    for i, b in enumerate(value[1:], 1):
        arc = (arc << 7) | (b & 0x7F)
        if arc.bit_length() > 64:
            raise SnmpError("OID arc too large")
        if not b & 0x80:
            arcs.append(arc)
            arc = 0
        elif i == len(value) - 1:
            raise SnmpError("truncated OID")
    return tuple(arcs)


def _dec_value(tag: int, value: bytes):
    if tag == INTEGER:
        return int.from_bytes(value, "big", signed=True) if value else 0
    if tag in UNSIGNED:
        if len(value) > 9:
            raise SnmpError("integer too long")
        return int.from_bytes(value, "big", signed=False) if value else 0
    if tag in (OCTET_STRING, OPAQUE):
        return bytes(value)
    if tag == OID:
        return _dec_oid(value)
    if tag == IPADDRESS:
        return str(ipaddress.IPv4Address(value)) if len(value) == 4 else None
    if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return _Missing(tag)
    if tag == NULL:
        return None
    raise SnmpError(f"unsupported value type 0x{tag:02x}")


def parse_response(packet: bytes) -> tuple[int, int, int, list[tuple[tuple[int, ...], object]]]:
    """Returns (request_id, error_status, error_index, varbinds)."""
    tag, msg, _ = _read(packet, 0, len(packet))
    if tag != SEQUENCE:
        raise SnmpError("not an SNMP message")
    _, version, pos = _read(msg, 0, len(msg))
    _, _community, pos = _read(msg, pos, len(msg))
    tag, pdu, _ = _read(msg, pos, len(msg))
    if tag != RESPONSE:
        raise SnmpError("not a response PDU")
    fields = []
    pos = 0
    for _ in range(3):
        t, v, pos = _read(pdu, pos, len(pdu))
        if t != INTEGER:
            raise SnmpError("bad PDU header")
        fields.append(_dec_value(INTEGER, v))
    t, vbl, _ = _read(pdu, pos, len(pdu))
    if t != SEQUENCE:
        raise SnmpError("bad varbind list")
    varbinds = []
    pos = 0
    while pos < len(vbl):
        t, vb, pos = _read(vbl, pos, len(vbl))
        if t != SEQUENCE:
            raise SnmpError("bad varbind")
        t_oid, oid_raw, p = _read(vb, 0, len(vb))
        if t_oid != OID:
            raise SnmpError("bad varbind name")
        t_val, val_raw, _ = _read(vb, p, len(vb))
        varbinds.append((_dec_oid(oid_raw), _dec_value(t_val, val_raw)))
        if len(varbinds) > 2000:
            raise SnmpError("too many varbinds")
    return fields[0], fields[1], fields[2], varbinds


# ---------------------------------------------------------------- client

def resolve_private(host: str, port: int) -> tuple[int, tuple]:
    """Resolve and insist on a private (internal) address: SNMP is never sent to the internet."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        raise SnmpError(f"cannot resolve {host}: {exc}") from None
    for family, _, _, _, addr in infos:
        ip = ipaddress.ip_address(addr[0].split("%")[0])
        if ip.is_private and not ip.is_multicast:
            return family, addr
    raise SnmpError(f"{host} does not resolve to a private address; SNMP polling is limited to internal devices")


class SnmpClient:
    def __init__(self, host: str, community: str, port: int = 161, timeout: float = 2.0, retries: int = 1):
        self.community = community.encode("utf-8")
        self.family, self.addr = resolve_private(host, port)
        self.timeout = timeout
        self.retries = retries
        self.requests = 0

    def _request(self, pdu_tag: int, oids: list[tuple[int, ...]], non_repeaters: int = 0, max_repetitions: int = 0):
        request_id = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
        packet = build_request(self.community, pdu_tag, request_id, oids, non_repeaters, max_repetitions)
        for _attempt in range(self.retries + 1):
            self.requests += 1
            with socket.socket(self.family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.addr)  # replies from any other address are dropped by the OS
                sock.send(packet)
                try:
                    while True:
                        reply = sock.recv(MAX_PACKET)
                        rid, err, idx, varbinds = parse_response(reply)
                        if rid == request_id:
                            break
                except socket.timeout:
                    continue
                except ConnectionRefusedError:
                    raise SnmpError("port unreachable (no SNMP agent listening)") from None
            if err:
                names = {1: "tooBig", 2: "noSuchName", 5: "genErr", 6: "noAccess", 16: "authorizationError"}
                raise SnmpError(f"agent returned error {names.get(err, err)} (index {idx})")
            return varbinds
        raise SnmpError("no response (wrong community, ACL, or device unreachable)")

    def get(self, oids: list[str]) -> dict:
        parsed = [parse_oid(o) for o in oids]
        return {".".join(map(str, o)): v for o, v in self._request(GET, parsed)}

    def walk(self, base: str, max_rows: int = 600, max_repetitions: int = 25) -> list[tuple[tuple[int, ...], object]]:
        root = parse_oid(base)
        current = root
        rows: list = []
        while len(rows) < max_rows:
            varbinds = self._request(GETBULK, [current], 0, max_repetitions)
            if not varbinds:
                break
            for oid, value in varbinds:
                if oid[:len(root)] != root or isinstance(value, _Missing):
                    return rows
                if oid <= current:  # agent not increasing: stop instead of looping
                    return rows
                rows.append((oid, value))
                current = oid
                if len(rows) >= max_rows:
                    break
        return rows


# ---------------------------------------------------------------- MIB-II interfaces

SYS_DESCR, SYS_UPTIME, SYS_NAME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"
IF_COLUMNS = {
    "descr": "1.3.6.1.2.1.2.2.1.2", "speed": "1.3.6.1.2.1.2.2.1.5", "admin": "1.3.6.1.2.1.2.2.1.7",
    "oper": "1.3.6.1.2.1.2.2.1.8", "in_octets": "1.3.6.1.2.1.2.2.1.10", "in_errors": "1.3.6.1.2.1.2.2.1.14",
    "out_octets": "1.3.6.1.2.1.2.2.1.16", "out_errors": "1.3.6.1.2.1.2.2.1.20",
    "name": "1.3.6.1.2.1.31.1.1.1.1", "hc_in": "1.3.6.1.2.1.31.1.1.1.6", "hc_out": "1.3.6.1.2.1.31.1.1.1.10",
    "high_speed": "1.3.6.1.2.1.31.1.1.1.15", "alias": "1.3.6.1.2.1.31.1.1.1.18",
}
IF_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}
MAX_INTERFACES = 512


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").replace("\x00", "").strip()
    return "" if value is None or isinstance(value, _Missing) else str(value)


def _num(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def poll_interfaces(client: SnmpClient) -> dict:
    """System group plus raw interface counters (rates are computed by the caller from two polls)."""
    system = client.get([SYS_DESCR, SYS_UPTIME, SYS_NAME])
    if all(isinstance(v, _Missing) or v is None for v in system.values()):
        raise SnmpError("device returned no system information")
    uptime = _num(system.get(SYS_UPTIME))
    ifaces: dict[int, dict] = {}
    for key, column in IF_COLUMNS.items():
        try:
            rows = client.walk(column, max_rows=MAX_INTERFACES)
        except SnmpError:
            if key in ("descr", "oper"):
                raise
            continue  # e.g. no ifXTable on an old device
        for oid, value in rows:
            index = oid[-1]
            if index < 1:
                continue
            if index not in ifaces:
                if len(ifaces) >= MAX_INTERFACES:
                    continue
                ifaces[index] = {}
            ifaces[index][key] = value
    out = {}
    for index, f in ifaces.items():
        high = _num(f.get("high_speed"))
        hc_in, hc_out = _num(f.get("hc_in")), _num(f.get("hc_out"))
        out[index] = {
            "name": _text(f.get("name")) or _text(f.get("descr")),
            "alias": _text(f.get("alias")),
            "admin_status": IF_STATUS.get(_num(f.get("admin")), "unknown"),
            "oper_status": IF_STATUS.get(_num(f.get("oper")), "unknown"),
            "speed_bps": high * 1_000_000 if high else _num(f.get("speed")),
            "in_octets": hc_in if hc_in is not None else _num(f.get("in_octets")),
            "out_octets": hc_out if hc_out is not None else _num(f.get("out_octets")),
            "bits64": hc_in is not None and hc_out is not None,
            "in_errors": _num(f.get("in_errors")),
            "out_errors": _num(f.get("out_errors")),
        }
    return {
        "sys_name": _text(system.get(SYS_NAME)), "sys_descr": _text(system.get(SYS_DESCR)),
        "sys_uptime_seconds": uptime // 100 if uptime is not None else None, "interfaces": out,
    }


def _delta(cur, prev, bits64: bool):
    if cur is None or prev is None:
        return None
    d = cur - prev
    if d < 0:
        if bits64:
            return None  # a 64-bit counter does not wrap in practice: it was reset
        d += 2 ** 32
    return d


def compute_rates(current: dict, previous: dict | None, elapsed: float) -> list[dict]:
    """Turn two polls into per-interface bits/s and errors/min. The first poll has no rates."""
    prev_ifaces = previous["interfaces"] if previous else {}
    rebooted = (previous is not None and current.get("sys_uptime_seconds") is not None
                and previous.get("sys_uptime_seconds") is not None
                and current["sys_uptime_seconds"] < previous["sys_uptime_seconds"])
    usable = previous is not None and not rebooted and elapsed > 0
    out = []
    for index, cur in sorted(current["interfaces"].items()):
        item = {k: cur[k] for k in ("name", "alias", "admin_status", "oper_status", "speed_bps")}
        item["index"] = index
        prev = prev_ifaces.get(index)
        if usable and prev:
            for key, name in (("in_octets", "in_bps"), ("out_octets", "out_bps")):
                d = _delta(cur[key], prev[key], cur["bits64"] and prev["bits64"])
                bps = d * 8 / elapsed if d is not None else None
                if bps is not None and cur["speed_bps"] and bps > cur["speed_bps"] * 1.5:
                    bps = None  # implausible: counter discontinuity
                item[name] = round(bps, 1) if bps is not None else None
            for key, name in (("in_errors", "in_errors_per_min"), ("out_errors", "out_errors_per_min")):
                d = _delta(cur[key], prev[key], False)
                item[name] = round(d * 60 / elapsed, 2) if d is not None else None
        out.append(item)
    return out
