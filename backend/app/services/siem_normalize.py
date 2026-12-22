"""
SIEM normalizers (Phase 4.3): turn source records into one common schema.

Supported `format` values:
  json              generic JSON objects (common field names are mapped)
  linux_auth        Linux auth.log / secure lines (sshd, sudo, useradd, usermod, gpasswd)
  windows_security  Windows Security event log records exported as JSON
  cloudtrail        AWS CloudTrail records (or {"Records": [...]} files)
  firewall          firewall syslog lines (netfilter/UFW, pfSense, FortiGate, Cisco ASA; see siem_firewall)

Every normalizer is a pure function: record in, dict out (or ValueError).
Canonical vocabulary used by the detection rules:
  category: authentication, iam, audit, process, dns, network, file, cloud, other
  action:   login, user_created, admin_granted, group_member_added, privilege_used,
            log_cleared, process_started, dns_query, account_locked, ... (else the source's own name)
  outcome:  success, failure, unknown
  severity: info, low, medium, high, critical
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

FORMATS = ("json", "linux_auth", "windows_security", "cloudtrail", "firewall")
CATEGORIES = ("authentication", "iam", "audit", "process", "dns", "network", "file", "cloud", "other")
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_RAW = 8000
MAX_MESSAGE = 2000
ADMIN_GROUPS = {"administrators", "domain admins", "enterprise admins", "schema admins", "sudo", "wheel", "admin",
                "admins"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clean_ip(value) -> str | None:
    if value is None:
        return None
    s = str(value).strip().strip("[]")
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _text(value, limit: int = 255) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s in ("-", "N/A"):
        return None
    return s[:limit]


def _parse_time(value) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = value / 1000 if value > 1e11 else value
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if s.isdigit():
        return _parse_time(int(s))
    s = s.replace("Z", "+00:00")
    # Windows exports sometimes carry 7 fractional digits.
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _settle_time(dt: datetime | None, received: datetime) -> datetime:
    """Missing or far-future timestamps fall back to the receive time."""
    if dt is None or dt > received + timedelta(days=1):
        return received
    return dt


def _raw(record) -> str:
    s = record if isinstance(record, str) else json.dumps(record, default=str, separators=(",", ":"))
    return s[:MAX_RAW]


def _event(received: datetime, **kw) -> dict:
    sev = kw.get("severity") or "info"
    cat = kw.get("category") or "other"
    out = kw.get("outcome") or "unknown"
    return {
        "event_time": _settle_time(kw.get("event_time"), received),
        "category": cat if cat in CATEGORIES else "other",
        "action": (kw.get("action") or "")[:80],
        "outcome": out if out in ("success", "failure", "unknown") else "unknown",
        "severity": sev if sev in SEVERITIES else "info",
        "user_name": _text(kw.get("user_name")),
        "src_ip": _clean_ip(kw.get("src_ip")),
        "dst_ip": _clean_ip(kw.get("dst_ip")),
        "dst_port": kw.get("dst_port") if isinstance(kw.get("dst_port"), int) and 0 < kw["dst_port"] <= 65535 else None,
        "protocol": (_text(kw.get("protocol"), 10) or "").lower() or None,
        "host": _text(kw.get("host")),
        "domain": (_text(kw.get("domain")) or "").lower().rstrip(".") or None,
        "file_hash": (_text(kw.get("file_hash"), 128) or "").lower() or None,
        "message": (kw.get("message") or "")[:MAX_MESSAGE],
        "raw": kw.get("raw", ""),
    }


# --------------------------------------------------------------------------
# generic JSON
# --------------------------------------------------------------------------

def _get(record: dict, *paths):
    lowered = {str(k).lower(): v for k, v in record.items()}
    for path in paths:
        flat = lowered.get(path.lower())
        if flat not in (None, "") and not isinstance(flat, (dict, list)):
            return flat
        cur = record
        ok = True
        for part in path.split("."):
            if isinstance(cur, dict):
                match = next((v for k, v in cur.items() if str(k).lower() == part.lower()), None)
                if match is None:
                    ok = False
                    break
                cur = match
            else:
                ok = False
                break
        if ok and cur not in (None, "") and not isinstance(cur, (dict, list)):
            return cur
    return None


_OUTCOME = {
    "success": "success", "succeeded": "success", "ok": "success", "allowed": "success", "allow": "success",
    "accepted": "success", "pass": "success", "true": "success",
    "failure": "failure", "fail": "failure", "failed": "failure", "denied": "failure", "deny": "failure",
    "rejected": "failure", "blocked": "failure", "error": "failure", "false": "failure",
}
_SEVERITY = {
    "debug": "info", "info": "info", "information": "info", "informational": "info", "notice": "low",
    "low": "low", "warn": "low", "warning": "low", "medium": "medium", "moderate": "medium", "error": "medium",
    "err": "medium", "high": "high", "severe": "high", "critical": "critical", "crit": "critical",
    "alert": "critical", "emergency": "critical", "fatal": "critical",
}
_LOGIN_ACTIONS = {"login", "logon", "signin", "sign_in", "sign-in", "authentication", "auth", "user_login",
                  "console_login", "ssh_login"}


def normalize_json(record, received: datetime) -> dict:
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    action = str(_get(record, "action", "event.action", "event", "event_type", "type") or "").strip().lower()
    category = str(_get(record, "category", "event.category") or "").strip().lower()
    outcome_raw = str(_get(record, "outcome", "event.outcome", "result", "status") or "").strip().lower()
    outcome = _OUTCOME.get(outcome_raw, "unknown")
    domain = _get(record, "domain", "query", "dns.question.name", "qname", "url.domain")
    if action in _LOGIN_ACTIONS:
        category, action = "authentication", "login"
    elif category in ("dns",) or (domain and action in ("dns", "dns_query", "query")):
        category, action = "dns", "dns_query"
    sev = _SEVERITY.get(str(_get(record, "severity", "level", "log.level") or "").strip().lower(), "info")
    return _event(
        received,
        event_time=_parse_time(_get(record, "@timestamp", "timestamp", "time", "event_time", "eventTime", "date")),
        category=category or "other", action=action, outcome=outcome, severity=sev,
        user_name=_get(record, "user", "username", "user_name", "user.name", "account"),
        src_ip=_get(record, "src_ip", "source_ip", "source.ip", "client_ip", "ip", "remote_addr", "srcip"),
        dst_ip=_get(record, "dst_ip", "dest_ip", "destination.ip", "dstip"),
        host=_get(record, "host", "hostname", "host.name", "computer"),
        domain=domain,
        file_hash=_get(record, "sha256", "hash", "file.hash.sha256", "sha1", "md5"),
        message=str(_get(record, "message", "msg", "log") or ""),
        raw=_raw(record),
    )


# --------------------------------------------------------------------------
# Linux auth.log
# --------------------------------------------------------------------------

_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SSH_FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_SSH_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")
_SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
_PAM_FAIL = re.compile(r"authentication failure;.*?(?:\buser=(?P<user>\S+))?\s*$")
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUP_ADD = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
_GPASSWD = re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<group>\S+)")


def _syslog_time(ts: str, received: datetime) -> datetime | None:
    if ts[:4].isdigit():
        return _parse_time(ts)
    try:
        dt = datetime.strptime(f"{received.year} {ts}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if dt > received + timedelta(days=1):  # syslog has no year: December lines read in January
        dt = dt.replace(year=dt.year - 1)
    return dt


def normalize_linux_auth(line, received: datetime) -> dict:
    if not isinstance(line, str) or not line.strip():
        raise ValueError("expected a non-empty log line")
    line = line.strip()[:MAX_RAW]
    m = _SYSLOG.match(line)
    if not m:
        raise ValueError("not a syslog line (expected 'Mon DD HH:MM:SS host process[pid]: message')")
    host, proc, msg = m.group("host"), m.group("proc"), m.group("msg")
    base = {"event_time": _syslog_time(m.group("ts"), received), "host": host, "message": msg, "raw": line}
    if "sshd" in proc:
        for pattern, outcome in ((_SSH_FAILED, "failure"), (_SSH_ACCEPTED, "success"), (_SSH_INVALID, "failure")):
            hit = pattern.search(msg)
            if hit:
                return _event(received, **base, category="authentication", action="login", outcome=outcome,
                              severity="low" if outcome == "failure" else "info",
                              user_name=hit.group("user") or None, src_ip=hit.group("ip"))
    if proc == "sudo":
        hit = _SUDO_CMD.search(msg)
        if hit:
            return _event(received, **base, category="iam", action="privilege_used", outcome="success",
                          user_name=hit.group("user"))
    hit = _PAM_FAIL.search(msg)
    if hit and "authentication failure" in msg:
        return _event(received, **base, category="authentication", action="login", outcome="failure", severity="low",
                      user_name=hit.group("user"))
    if proc == "useradd":
        hit = _USERADD.search(msg)
        if hit:
            return _event(received, **base, category="iam", action="user_created", outcome="success", severity="low",
                          user_name=hit.group("user"))
    for pattern in (_GROUP_ADD, _GPASSWD):
        hit = pattern.search(msg)
        if hit:
            admin = hit.group("group").lower() in ADMIN_GROUPS
            return _event(received, **{**base, "message": f"{msg} (group: {hit.group('group')})"}, category="iam",
                          action="admin_granted" if admin else "group_member_added", outcome="success",
                          severity="high" if admin else "low", user_name=hit.group("user"))
    return _event(received, **base, category="other", action=proc[:80])


# --------------------------------------------------------------------------
# Windows Security log (JSON export, flat or System/EventData nested)
# --------------------------------------------------------------------------

def _flatten(record: dict) -> dict:
    flat: dict = {}
    for key, value in record.items():
        if isinstance(value, dict) and key in ("System", "EventData", "Event", "UserData"):
            flat.update(_flatten(value))
        elif isinstance(value, dict) and key == "TimeCreated" and "SystemTime" in value:
            flat["TimeCreated"] = value["SystemTime"]
        else:
            flat.setdefault(key, value)
    return flat


_WIN_EVENTS = {
    4624: ("authentication", "login", "success", "info"),
    4625: ("authentication", "login", "failure", "low"),
    4720: ("iam", "user_created", "success", "low"),
    4672: ("iam", "privilege_used", "success", "info"),
    4688: ("process", "process_started", "success", "info"),
    4740: ("iam", "account_locked", "success", "medium"),
    1102: ("audit", "log_cleared", "success", "critical"),
}


def normalize_windows_security(record, received: datetime) -> dict:
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    f = _flatten(record)
    try:
        event_id = int(str(f.get("EventID", f.get("EventId", f.get("Id", "")))).strip())
    except ValueError:
        raise ValueError("missing or invalid EventID")
    when = _parse_time(f.get("TimeCreated") or f.get("TimeGenerated") or f.get("@timestamp"))
    host = f.get("Computer") or f.get("MachineName")
    common = dict(event_time=when, host=host, src_ip=f.get("IpAddress"), raw=_raw(record),
                  message=str(f.get("Message") or f"Windows Security event {event_id}"))
    if event_id in (4728, 4732, 4756):
        group = str(f.get("TargetUserName") or f.get("GroupName") or "")
        member = f.get("MemberName") or f.get("MemberSid")
        admin = group.lower() in ADMIN_GROUPS
        return _event(received, **common, category="iam", action="admin_granted" if admin else "group_member_added",
                      outcome="success", severity="high" if admin else "low", user_name=member,
                      domain=None)
    cat, action, outcome, sev = _WIN_EVENTS.get(event_id, ("other", f"windows_{event_id}", "unknown", "info"))
    user = f.get("TargetUserName") if event_id in (4624, 4625, 4720, 4740) else f.get("SubjectUserName")
    msg = common.pop("message")
    if event_id == 4688 and f.get("NewProcessName"):
        msg = f"Process started: {f.get('NewProcessName')} {f.get('CommandLine') or ''}".strip()
    return _event(received, **common, category=cat, action=action, outcome=outcome, severity=sev,
                  user_name=user, message=msg)


# --------------------------------------------------------------------------
# AWS CloudTrail
# --------------------------------------------------------------------------

def normalize_cloudtrail(record, received: datetime) -> dict:
    if not isinstance(record, dict) or "eventName" not in record:
        raise ValueError("expected a CloudTrail record with eventName")
    name = str(record.get("eventName"))
    ident = record.get("userIdentity") or {}
    user = ident.get("userName") or (ident.get("sessionContext", {}) or {}).get("sessionIssuer", {}).get("userName")
    if ident.get("type") == "Root":
        user = "root"
    user = user or ident.get("arn")
    params = record.get("requestParameters") or {}
    failed = bool(record.get("errorCode"))
    common = dict(event_time=_parse_time(record.get("eventTime")), src_ip=record.get("sourceIPAddress"),
                  host=record.get("awsRegion"), raw=_raw(record), user_name=user,
                  message=f"{record.get('eventSource', '')} {name}" + (f" ({record.get('errorCode')})" if failed else ""))
    if name == "ConsoleLogin":
        ok = (record.get("responseElements") or {}).get("ConsoleLogin") == "Success"
        return _event(received, **common, category="authentication", action="login",
                      outcome="success" if ok else "failure", severity="info" if ok else "low")
    outcome = "failure" if failed else "success"
    if name == "CreateUser":
        common["user_name"] = params.get("userName") or user
        return _event(received, **common, category="iam", action="user_created", outcome=outcome, severity="low")
    if name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and str(
            params.get("policyArn", "")).endswith("/AdministratorAccess"):
        return _event(received, **common, category="iam", action="admin_granted", outcome=outcome,
                      severity="high" if not failed else "low")
    if name == "AddUserToGroup" and "admin" in str(params.get("groupName", "")).lower():
        common["user_name"] = params.get("userName") or user
        return _event(received, **common, category="iam", action="admin_granted", outcome=outcome,
                      severity="high" if not failed else "low")
    if name in ("StopLogging", "DeleteTrail"):
        return _event(received, **common, category="audit", action="log_cleared", outcome=outcome,
                      severity="critical" if not failed else "medium")
    return _event(received, **common, category="cloud", action=name, outcome=outcome)


def normalize_firewall(record, received: datetime) -> dict:
    from app.services import siem_firewall

    raw_line = record.get("line") if isinstance(record, dict) else record
    fields = siem_firewall.parse(record, received)
    return _event(received, **fields, raw=_raw(raw_line if isinstance(raw_line, str) else record))


NORMALIZERS = {
    "json": normalize_json,
    "linux_auth": normalize_linux_auth,
    "windows_security": normalize_windows_security,
    "cloudtrail": normalize_cloudtrail,
    "firewall": normalize_firewall,
}


def expand(fmt: str, events: list) -> list:
    """CloudTrail files wrap records in {"Records": [...]}; unwrap them."""
    if fmt != "cloudtrail":
        return events
    out = []
    for e in events:
        if isinstance(e, dict) and isinstance(e.get("Records"), list):
            out.extend(e["Records"])
        else:
            out.append(e)
    return out


def normalize(fmt: str, record, received: datetime | None = None) -> dict:
    if fmt not in NORMALIZERS:
        raise ValueError(f"unknown format '{fmt}'")
    return NORMALIZERS[fmt](record, received or _now())
