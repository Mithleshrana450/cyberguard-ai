"""
Firewall syslog parsing (Phase 4.6b) for the SIEM format `firewall`.

A record is either a raw syslog line or {"line": ..., "format": hint, "sender": ip}.
`format` is one of FIREWALL_FORMATS; "auto" detects the vendor from the message.

Supported message formats:
  netfilter  Linux iptables / nftables / UFW kernel log: "... SRC=a DST=b PROTO=TCP SPT=1 DPT=22"
  pfsense    pfSense / OPNsense `filterlog` CSV lines
  fortigate  FortiGate key=value traffic logs (srcip=, dstip=, dstport=, action=)
  cisco_asa  Cisco ASA / FTD %ASA-n-1060xx and 30201x messages

Connection events become category "network", action "connection", with the
outcome success (allowed) or failure (denied/dropped). Lines that are not
recognised are still stored, as category "other" with the original message:
nothing is guessed.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

FIREWALL_FORMATS = ("auto", "netfilter", "pfsense", "fortigate", "cisco_asa")

_PRI = re.compile(r"^<(\d{1,3})>")
_RFC5424 = re.compile(
    r"^1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}(?:\s\d{4})?\s\d\d:\d\d:\d\d)\s+"
    r"(?:(?P<host>[\w.\-:]*[\w.\-])\s+)?(?:(?P<tag>[\w\-./]+?)(?:\[\d+\])?:\s*|:\s*)?(?P<msg>.*)$", re.S)

_DENY = {"deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected", "discard"}
_ALLOW = {"accept", "accepted", "allow", "allowed", "pass", "permit", "permitted", "close", "timeout",
          "server-rst", "client-rst", "built", "start", "ip-conn"}
_PROTO = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmpv6", "132": "sctp"}


def _proto(value) -> str | None:
    if value is None:
        return None
    v = str(value).strip().lower()
    v = _PROTO.get(v, v)
    return v[:10] if re.fullmatch(r"[a-z0-9\-]{1,10}", v) else None


def _port(value) -> int | None:
    try:
        p = int(value)
    except (TypeError, ValueError):
        return None
    return p if 0 < p <= 65535 else None


def _outcome(word: str | None) -> str:
    w = (word or "").strip().strip('"').lower()
    if w in _DENY:
        return "failure"
    if w in _ALLOW:
        return "success"
    return "unknown"


def _conn(outcome: str, src, dst, dport, proto, **extra) -> dict:
    return {"category": "network", "action": "connection", "outcome": outcome,
            "severity": "low" if outcome == "failure" else "info",
            "src_ip": src, "dst_ip": dst, "dst_port": _port(dport), "protocol": _proto(proto), **extra}


# --------------------------------------------------------------------------- vendors

_NF_PREFIX_WORD = re.compile(r"\b(BLOCK|DROP|DROPPED|REJECT|DENY|DENIED|ACCEPT|ALLOW|PASS)\b", re.I)
_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


def parse_netfilter(msg: str) -> dict | None:
    if " SRC=" not in f" {msg}" or "DST=" not in msg:
        return None
    head = msg.split("IN=", 1)[0]
    kv = {k.upper(): v.strip('"') for k, v in _KV.findall(msg)}
    word = _NF_PREFIX_WORD.search(head)
    return _conn(_outcome(word.group(1)) if word else "unknown", kv.get("SRC"), kv.get("DST"), kv.get("DPT"),
                 kv.get("PROTO"))


def parse_pfsense(msg: str) -> dict | None:
    body = msg.split("filterlog", 1)[-1].lstrip("[0123456789]: ") if "filterlog" in msg else msg
    f = body.strip().split(",")
    if len(f) < 10 or f[6] not in ("pass", "block", "reject") or f[8] not in ("4", "6"):
        return None
    if f[8] == "4" and len(f) >= 20:
        proto, src, dst, rest = f[16], f[18], f[19], f[20:]
    elif f[8] == "6" and len(f) >= 17:
        proto, src, dst, rest = f[12], f[15], f[16], f[17:]
    else:
        return None
    dport = rest[1] if proto.lower() in ("tcp", "udp", "sctp") and len(rest) >= 2 else None
    return _conn(_outcome(f[6]), src, dst, dport, proto)


def _fortigate_time(kv: dict) -> datetime | None:
    date, clock = kv.get("date"), kv.get("time")
    if not date or not clock:
        return None
    try:
        dt = datetime.strptime(f"{date} {clock}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    tz = re.fullmatch(r"([+-])(\d\d):?(\d\d)", kv.get("tz", ""))
    offset = timedelta(hours=int(tz.group(2)), minutes=int(tz.group(3))) * (1 if tz.group(1) == "+" else -1) if tz \
        else timedelta(0)
    return dt.replace(tzinfo=timezone(offset)).astimezone(timezone.utc)


def parse_fortigate(msg: str) -> dict | None:
    if "srcip=" not in msg or "dstip=" not in msg:
        return None
    kv = {k.lower(): v.strip('"') for k, v in _KV.findall(msg)}
    ev = _conn(_outcome(kv.get("action")), kv.get("srcip"), kv.get("dstip"), kv.get("dstport"),
               kv.get("proto") or kv.get("service"))
    if kv.get("devname"):
        ev["host"] = kv["devname"]
    when = _fortigate_time(kv)
    if when:
        ev["event_time"] = when
    if kv.get("type") and kv["type"] != "traffic":
        ev["action"] = f"fortigate_{kv['type']}"[:80]
        ev["category"] = "network" if kv["type"] in ("utm", "anomaly") else "other"
    return ev


_ASA_ID = re.compile(r"%(?:ASA|FTD)-\d-(\d{6})")
_EP = r"(?:\S+?:)?(?P<{n}>[0-9a-fA-F.:]+?)/(?P<{p}>\d+)"
_ASA = {
    "106023": re.compile(r"Deny (?P<proto>\w+) src " + _EP.format(n="src", p="sport") + r" dst "
                         + _EP.format(n="dst", p="dport")),
    "106100": re.compile(r"access-list \S+ (?P<act>permitted|denied) (?P<proto>\w+) [^/\s]+/(?P<src>[0-9a-fA-F.:]+)"
                         r"\((?P<sport>\d+)\)(?:\([^)]*\))? -> [^/\s]+/(?P<dst>[0-9a-fA-F.:]+)\((?P<dport>\d+)\)"),
    "106001": re.compile(r"Inbound (?P<proto>TCP) connection denied from (?P<src>[0-9a-fA-F.:]+)/(?P<sport>\d+) "
                         r"to (?P<dst>[0-9a-fA-F.:]+)/(?P<dport>\d+)"),
    "106006": re.compile(r"Deny inbound (?P<proto>UDP) from (?P<src>[0-9a-fA-F.:]+)/(?P<sport>\d+) "
                         r"to (?P<dst>[0-9a-fA-F.:]+)/(?P<dport>\d+)"),
    "106015": re.compile(r"Deny (?P<proto>TCP) \(no connection\) from (?P<src>[0-9a-fA-F.:]+)/(?P<sport>\d+) "
                         r"to (?P<dst>[0-9a-fA-F.:]+)/(?P<dport>\d+)"),
}
_ASA["106007"] = _ASA["106006"]
_ASA_BUILT = re.compile(
    r"Built (?P<dir>inbound|outbound) (?P<proto>TCP|UDP|ICMP) connection \d+ for "
    r"(?:\S+?:)?(?P<a>[0-9a-fA-F.:]+?)/(?P<ap>\d+) \([^)]*\) to (?:\S+?:)?(?P<b>[0-9a-fA-F.:]+?)/(?P<bp>\d+)")


def parse_cisco_asa(msg: str) -> dict | None:
    m = _ASA_ID.search(msg)
    if not m:
        return None
    mid = m.group(1)
    if mid in ("302013", "302015"):
        b = _ASA_BUILT.search(msg)
        if not b:
            return None
        if b.group("dir") == "inbound":
            return _conn("success", b.group("a"), b.group("b"), b.group("bp"), b.group("proto"))
        return _conn("success", b.group("b"), b.group("a"), b.group("ap"), b.group("proto"))
    pattern = _ASA.get(mid)
    hit = pattern.search(msg) if pattern else None
    if not hit:
        return None
    act = hit.groupdict().get("act") or "deny"
    return _conn(_outcome(act), hit.group("src"), hit.group("dst"), hit.group("dport"), hit.group("proto"))


PARSERS = {"netfilter": parse_netfilter, "pfsense": parse_pfsense, "fortigate": parse_fortigate,
           "cisco_asa": parse_cisco_asa}
_AUTO_ORDER = ("cisco_asa", "fortigate", "pfsense", "netfilter")


# --------------------------------------------------------------------------- header

def split_header(line: str, received: datetime) -> dict:
    """Strip <PRI> and an RFC 5424 or RFC 3164 header. Returns {ts, host, tag, msg} (ts may be None)."""
    rest = line
    pri = _PRI.match(rest)
    if pri:
        rest = rest[pri.end():]
    m = _RFC5424.match(rest)
    if m:
        ts = _iso(m.group("ts"))
        app = m.group("app")
        return {"ts": ts, "host": None if m.group("host") == "-" else m.group("host"),
                "tag": None if app == "-" else app, "msg": m.group("msg")}
    m = _RFC3164.match(rest)
    if m:
        return {"ts": _bsd_time(m.group("ts"), received), "host": m.group("host"), "tag": m.group("tag"),
                "msg": m.group("msg")}
    return {"ts": None, "host": None, "tag": None, "msg": rest}


def _iso(ts: str) -> datetime | None:
    if ts == "-":
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _bsd_time(ts: str, received: datetime) -> datetime | None:
    ts = re.sub(r"\s+", " ", ts)
    for fmt, has_year in (("%b %d %Y %H:%M:%S", True), ("%b %d %H:%M:%S", False)):
        try:
            dt = datetime.strptime(ts if has_year else f"{received.year} {ts}",
                                   fmt if has_year else f"%Y {fmt}").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if not has_year and dt > received + timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)
        return dt
    return None


def parse(record, received: datetime) -> dict:
    """Return the fields for siem_normalize._event (without received/raw handling)."""
    if isinstance(record, dict):
        line, hint, sender = record.get("line"), record.get("format") or "auto", record.get("sender")
    else:
        line, hint, sender = record, "auto", None
    if not isinstance(line, str) or not line.strip():
        raise ValueError("expected a non-empty syslog line")
    if hint not in FIREWALL_FORMATS:
        raise ValueError(f"unknown firewall format '{hint}'")
    line = line.strip()
    head = split_header(line, received)
    msg = head["msg"]
    if head["tag"] == "filterlog" and hint == "auto":
        hint = "pfsense"
    order = _AUTO_ORDER if hint == "auto" else (hint,)
    parsed = None
    for name in order:
        parsed = PARSERS[name](msg)
        if parsed:
            break
    base = {"event_time": head["ts"], "host": head["host"] or sender, "message": msg or line}
    if parsed:
        return {**base, **parsed}
    return {**base, "category": "other", "action": (head["tag"] or "syslog")[:80]}
