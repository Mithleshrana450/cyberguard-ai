"""
Network monitoring through collectors (Phase 4.6).

A collector is an enrolled endpoint agent with `collector_enabled`. It runs
inside the customer's network and:
  * polls `/endpoints/agent/collector/config` for its monitors and any pending
    discovery jobs (claiming them),
  * reports monitor results (ICMP ping, TCP connect, SNMP v2c interfaces), and
  * reports discovery results.

The server never sends commands: only check definitions that the agent
validates again before running them. SNMP community strings are never sent or
stored here; a monitor names an SNMP *profile* configured on the collector.

Every value shown in the UI comes from a collector result; when results stop
arriving the monitor is shown as "stale", never as up.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.endpoint import Device
from app.models.network import (NetworkHost, NetworkInterface, NetworkInterfaceSample, NetworkMonitor,
                                NetworkMonitorResult, NetworkScan, NetworkScanStatus)
from app.models.organization import Organization
from app.models.siem import SiemAlert, SiemAlertStatus
from app.services.audit_log import record_audit_log
from app.services.network_analysis import COMMON_PORTS, check_target_authorized
from app.services.notifications import alert_raised

CHECK_TYPES = ("icmp", "tcp", "snmp")
MIN_INTERVAL = {"icmp": 30, "tcp": 30, "snmp": 60}
DEFAULT_INTERVAL = {"icmp": 60, "tcp": 60, "snmp": 300}
MAX_INTERVAL = 3600
STALE_MIN_SECONDS = 300
DISCOVERY_MAX_PREFIX = 24  # 254 hosts per discovery job
MAX_ACTIVE_DISCOVERY = 3
DISCOVERY_TIMEOUT = timedelta(minutes=30)
HISTORY_MAX_HOURS = 168
HISTORY_BUCKETS = 120
FUTURE_SKEW = timedelta(minutes=5)
OPER_UP = "up"

_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$")
_PROFILE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clean(value, limit: int) -> str:
    return _CONTROL.sub(" ", str(value or "")).strip()[:limit]


def _unprocessable(msg: str) -> HTTPException:
    return HTTPException(422, msg)


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------

def validate_target(check_type: str, target: str) -> str:
    """Hostname or IP literal. Never starts with '-' (argument injection into ping)."""
    raw = (target or "").strip().lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_multicast or ip.is_unspecified or (ip.version == 4 and str(ip) == "255.255.255.255"):
            raise _unprocessable("Multicast, broadcast and unspecified addresses cannot be monitored.")
        if check_type == "snmp" and not ip.is_private:
            raise _unprocessable("SNMP polling is limited to private (internal) addresses.")
        return str(ip)
    if not _HOSTNAME.match(raw):
        raise _unprocessable("Target must be an IP address or a hostname (letters, digits, dots and hyphens).")
    return raw.rstrip(".")


def _check_port(check_type: str, port) -> int | None:
    if check_type == "icmp":
        return None
    if check_type == "snmp":
        port = port or 161
    if port is None:
        raise _unprocessable("A TCP monitor needs a port.")
    port = int(port)
    if not 1 <= port <= 65535:
        raise _unprocessable("Port must be between 1 and 65535.")
    return port


def _interval(check_type: str, value) -> int:
    value = DEFAULT_INTERVAL[check_type] if value is None else int(value)
    if not MIN_INTERVAL[check_type] <= value <= MAX_INTERVAL:
        raise _unprocessable(f"Interval for {check_type} monitors must be {MIN_INTERVAL[check_type]}-{MAX_INTERVAL} seconds.")
    return value


def _profile(check_type: str, value) -> str | None:
    if check_type != "snmp":
        return None
    value = (value or "default").strip()
    if not _PROFILE.match(value):
        raise _unprocessable("SNMP profile names use letters, digits, '.', '_' and '-' (max 40).")
    return value


# --------------------------------------------------------------------------
# collectors
# --------------------------------------------------------------------------

def list_collectors(db: Session, ctx: TenantContext) -> list[Device]:
    return (db.query(Device).filter(Device.organization_id == ctx.org_id, Device.revoked_at.is_(None))
            .order_by(Device.collector_enabled.desc(), Device.hostname).all())


def monitor_counts(db: Session, org_id) -> dict:
    rows = db.query(NetworkMonitor.collector_id, func.count(NetworkMonitor.id)).filter(
        NetworkMonitor.organization_id == org_id).group_by(NetworkMonitor.collector_id).all()
    return {str(k): v for k, v in rows if k}


def set_collector(db: Session, ctx: TenantContext, device_id, enabled: bool) -> Device:
    device = get_owned_or_404(db, Device, device_id, ctx, "Device")
    if device.revoked_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A revoked device cannot be a collector.")
    if device.collector_enabled != enabled:
        device.collector_enabled = enabled
        record_audit_log(db, ctx.user_id, "network.collector_" + ("enabled" if enabled else "disabled"),
                         details=f"{device.hostname} ({device.id})", organization_id=ctx.org_id, commit=False)
        db.commit()
        db.refresh(device)
    return device


def _collector_for(db: Session, ctx: TenantContext, collector_id) -> Device:
    try:
        cid = uuid.UUID(str(collector_id))
    except (TypeError, ValueError):
        raise _unprocessable("Choose a collector.")
    device = db.query(Device).filter(Device.id == cid, Device.organization_id == ctx.org_id).first()
    if device is None or device.revoked_at is not None or not device.collector_enabled:
        raise _unprocessable("Choose an enrolled device with collector mode turned on (Network > Collectors).")
    return device


# --------------------------------------------------------------------------
# monitors (admin)
# --------------------------------------------------------------------------

def effective_status(m: NetworkMonitor, collector: Device | None = None, now: datetime | None = None) -> str:
    """What the UI shows. 'stale' means no recent result: the state is unknown, not up."""
    if not m.enabled:
        return "paused"
    if m.collector_id is None or (collector is not None and (collector.revoked_at or not collector.collector_enabled)):
        return "no_collector"
    last = _aware(m.last_check_at)
    if last is None:
        return "pending"
    now = now or _now()
    if now - last > timedelta(seconds=max(3 * m.interval_seconds, STALE_MIN_SECONDS)):
        return "stale"
    return m.status


def create_monitor(db: Session, ctx: TenantContext, data: dict) -> NetworkMonitor:
    from app.services import plan_service

    plan_service.assert_can_add_monitor(db, ctx.org_id)
    check_type = data["check_type"]
    collector = _collector_for(db, ctx, data.get("collector_id"))
    m = NetworkMonitor(
        organization_id=ctx.org_id, collector_id=collector.id, name=_clean(data["name"], 120) or data["target"],
        check_type=check_type, target=validate_target(check_type, data["target"]),
        port=_check_port(check_type, data.get("port")), snmp_profile=_profile(check_type, data.get("snmp_profile")),
        interval_seconds=_interval(check_type, data.get("interval_seconds")),
        timeout_ms=int(data.get("timeout_ms") or 2000), failure_threshold=int(data.get("failure_threshold") or 3),
        latency_warn_ms=data.get("latency_warn_ms"), enabled=data.get("enabled", True), status="pending",
        created_by=ctx.user_id,
    )
    db.add(m)
    db.flush()
    record_audit_log(db, ctx.user_id, "network.monitor_created",
                     details=f"{m.name}: {check_type} {m.target}{':' + str(m.port) if m.port else ''} via {collector.hostname}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(m)
    return m


def update_monitor(db: Session, ctx: TenantContext, monitor_id, changes: dict) -> NetworkMonitor:
    m = get_owned_or_404(db, NetworkMonitor, monitor_id, ctx, "Monitor")
    reset = False
    if changes.get("collector_id") is not None:
        new = _collector_for(db, ctx, changes["collector_id"]).id
        reset = new != m.collector_id
        m.collector_id = new
    if changes.get("target") is not None:
        target = validate_target(m.check_type, changes["target"])
        reset = reset or target != m.target
        m.target = target
    if "port" in changes and (changes["port"] is not None or m.check_type == "snmp"):
        port = _check_port(m.check_type, changes["port"])
        reset = reset or port != m.port
        m.port = port
    if changes.get("snmp_profile") is not None:
        m.snmp_profile = _profile(m.check_type, changes["snmp_profile"])
    if changes.get("name") is not None:
        m.name = _clean(changes["name"], 120) or m.target
    if changes.get("interval_seconds") is not None:
        m.interval_seconds = _interval(m.check_type, changes["interval_seconds"])
    for field in ("timeout_ms", "failure_threshold"):
        if changes.get(field) is not None:
            setattr(m, field, int(changes[field]))
    if "latency_warn_ms" in changes:
        m.latency_warn_ms = changes["latency_warn_ms"]
    if changes.get("enabled") is not None:
        m.enabled = bool(changes["enabled"])
    if reset:
        # A different target or collector: earlier state no longer describes it.
        m.status, m.consecutive_failures, m.down_alerted_at = "pending", 0, None
        m.last_check_at = m.last_latency_ms = m.last_loss_pct = m.last_error = None
    record_audit_log(db, ctx.user_id, "network.monitor_updated",
                     details=f"{m.name} ({m.id}): {', '.join(sorted(k for k, v in changes.items() if v is not None))}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(m)
    return m


def delete_monitor(db: Session, ctx: TenantContext, monitor_id) -> None:
    m = get_owned_or_404(db, NetworkMonitor, monitor_id, ctx, "Monitor")
    iface_ids = [i for (i,) in db.query(NetworkInterface.id).filter(NetworkInterface.monitor_id == m.id)]
    if iface_ids:
        db.query(NetworkInterfaceSample).filter(NetworkInterfaceSample.interface_id.in_(iface_ids)).delete(
            synchronize_session=False)
        db.query(NetworkInterface).filter(NetworkInterface.id.in_(iface_ids)).delete(synchronize_session=False)
    db.query(NetworkMonitorResult).filter(NetworkMonitorResult.monitor_id == m.id).delete(synchronize_session=False)
    record_audit_log(db, ctx.user_id, "network.monitor_deleted", details=f"{m.name}: {m.check_type} {m.target}",
                     organization_id=ctx.org_id, commit=False)
    db.delete(m)
    db.commit()


def list_monitors(db: Session, ctx: TenantContext, *, q: str = "", check_type: str = "", state: str = "",
                  collector_id: str = "") -> list[tuple[NetworkMonitor, str]]:
    query = db.query(NetworkMonitor).filter(NetworkMonitor.organization_id == ctx.org_id)
    if check_type in CHECK_TYPES:
        query = query.filter(NetworkMonitor.check_type == check_type)
    if collector_id:
        try:
            query = query.filter(NetworkMonitor.collector_id == uuid.UUID(collector_id))
        except ValueError:
            return []
    if q:
        like = f"%{q.strip().lower()[:100]}%"
        query = query.filter(func.lower(NetworkMonitor.name).like(like) | func.lower(NetworkMonitor.target).like(like))
    collectors = {d.id: d for d in db.query(Device).filter(Device.organization_id == ctx.org_id)}
    now = _now()
    rows = [(m, effective_status(m, collectors.get(m.collector_id), now))
            for m in query.order_by(NetworkMonitor.name).limit(1000)]
    if state:
        rows = [r for r in rows if r[1] == state]
    return rows


def collector_names(db: Session, org_id) -> dict:
    return {d.id: (d.display_name or d.hostname) for d in db.query(Device).filter(Device.organization_id == org_id)}


def history(db: Session, ctx: TenantContext, monitor_id, hours: int) -> dict:
    m = get_owned_or_404(db, NetworkMonitor, monitor_id, ctx, "Monitor")
    hours = max(1, min(HISTORY_MAX_HOURS, hours))
    end = _now()
    start = end - timedelta(hours=hours)
    rows = (db.query(NetworkMonitorResult.checked_at, NetworkMonitorResult.ok, NetworkMonitorResult.latency_ms,
                     NetworkMonitorResult.loss_pct)
            .filter(NetworkMonitorResult.monitor_id == m.id, NetworkMonitorResult.checked_at >= start)
            .order_by(NetworkMonitorResult.checked_at).all())
    width = (end - start) / HISTORY_BUCKETS
    buckets: dict[int, dict] = {}
    for at, ok, lat, loss in rows:
        idx = min(HISTORY_BUCKETS - 1, int((_aware(at) - start) / width))
        b = buckets.setdefault(idx, {"n": 0, "fail": 0, "lat": [], "loss": []})
        b["n"] += 1
        b["fail"] += 0 if ok else 1
        if lat is not None:
            b["lat"].append(lat)
        if loss is not None:
            b["loss"].append(loss)
    points = []
    for idx in sorted(buckets):
        b = buckets[idx]
        points.append({
            "at": start + width * idx, "checks": b["n"], "failures": b["fail"],
            "latency_ms": round(sum(b["lat"]) / len(b["lat"]), 2) if b["lat"] else None,
            "max_latency_ms": round(max(b["lat"]), 2) if b["lat"] else None,
            "loss_pct": round(sum(b["loss"]) / len(b["loss"]), 1) if b["loss"] else None,
        })
    total = len(rows)
    ok_count = sum(1 for r in rows if r[1])
    lats = [r[2] for r in rows if r[2] is not None]
    return {
        "hours": hours, "checks": total, "uptime_pct": round(100 * ok_count / total, 2) if total else None,
        "avg_latency_ms": round(sum(lats) / len(lats), 2) if lats else None, "points": points,
    }


def interfaces(db: Session, ctx: TenantContext, monitor_id) -> list[NetworkInterface]:
    m = get_owned_or_404(db, NetworkMonitor, monitor_id, ctx, "Monitor")
    return db.query(NetworkInterface).filter(NetworkInterface.monitor_id == m.id).order_by(NetworkInterface.if_index).all()


def set_interface_alert(db: Session, ctx: TenantContext, iface_id, alert_on_down: bool) -> NetworkInterface:
    iface = get_owned_or_404(db, NetworkInterface, iface_id, ctx, "Interface")
    if iface.alert_on_down != alert_on_down:
        iface.alert_on_down = alert_on_down
        # Do not alert for an interface that is already down when it starts being watched.
        iface.down_alerted_at = _now() if alert_on_down and iface.oper_status != OPER_UP else None
        record_audit_log(db, ctx.user_id, "network.interface_alerting",
                         details=f"{iface.name or iface.if_index} ({iface.id}): alert_on_down={alert_on_down}",
                         organization_id=ctx.org_id, commit=False)
        db.commit()
        db.refresh(iface)
    return iface


def interface_samples(db: Session, ctx: TenantContext, iface_id, hours: int) -> dict:
    iface = get_owned_or_404(db, NetworkInterface, iface_id, ctx, "Interface")
    hours = max(1, min(HISTORY_MAX_HOURS, hours))
    rows = (db.query(NetworkInterfaceSample.checked_at, NetworkInterfaceSample.in_bps, NetworkInterfaceSample.out_bps)
            .filter(NetworkInterfaceSample.interface_id == iface.id,
                    NetworkInterfaceSample.checked_at >= _now() - timedelta(hours=hours))
            .order_by(NetworkInterfaceSample.checked_at).limit(5000).all())
    return {"hours": hours, "points": [{"at": _aware(a), "in_bps": i, "out_bps": o} for a, i, o in rows]}


def overview(db: Session, ctx: TenantContext) -> dict:
    from app.services import plan_service

    rows = list_monitors(db, ctx)
    counts: dict[str, int] = {}
    for _, st in rows:
        counts[st] = counts.get(st, 0) + 1
    collectors = [d for d in list_collectors(db, ctx) if d.collector_enabled]
    from app.services.endpoint_service import device_status

    plan = plan_service.plan_for(db, ctx.org_id)
    return {
        "monitors": len(rows), "by_status": counts,
        "collectors": len(collectors), "collectors_online": sum(1 for d in collectors if device_status(d) == "online"),
        "interfaces_down": db.query(func.count(NetworkInterface.id)).filter(
            NetworkInterface.organization_id == ctx.org_id, NetworkInterface.alert_on_down.is_(True),
            NetworkInterface.admin_status == "up", NetworkInterface.oper_status != OPER_UP).scalar(),
        "limit": plan.max_monitors, "retention_days": plan.network_retention_days,
        "server_side_scan": _server_side_scan_allowed(),
    }


def _server_side_scan_allowed() -> bool:
    from app.core.config import settings

    return bool(settings.ALLOW_SERVER_SIDE_NETWORK_SCAN)


# --------------------------------------------------------------------------
# discovery jobs
# --------------------------------------------------------------------------

def create_discovery(db: Session, ctx: TenantContext, target_range: str, collector_id, confirmed: bool) -> NetworkScan:
    if not confirmed:
        raise _unprocessable("Confirm that your organization owns or is authorized to scan this network.")
    collector = _collector_for(db, ctx, collector_id)
    auth = check_target_authorized(target_range, max_prefix=DISCOVERY_MAX_PREFIX)
    if not auth.is_authorized:
        raise HTTPException(status.HTTP_403_FORBIDDEN, auth.error)
    active = db.query(func.count(NetworkScan.id)).filter(
        NetworkScan.organization_id == ctx.org_id,
        NetworkScan.status.in_([NetworkScanStatus.PENDING, NetworkScanStatus.RUNNING])).scalar()
    if active >= MAX_ACTIVE_DISCOVERY:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"{active} discovery scans are already queued or running; wait for them to finish.")
    hosts = auth.network.num_addresses - (2 if auth.network.prefixlen <= 30 else 0)
    scan = NetworkScan(user_id=ctx.user_id, organization_id=ctx.org_id, target_range=str(auth.network),
                       status=NetworkScanStatus.PENDING, hosts_scanned=max(1, hosts), collector_id=collector.id)
    db.add(scan)
    db.flush()
    record_audit_log(db, ctx.user_id, "network.discovery_requested",
                     details=f"{scan.target_range} via {collector.hostname}; scope authorized by requester",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(scan)
    return scan


def fail_stale_discovery(db: Session) -> int:
    cutoff = _now() - DISCOVERY_TIMEOUT
    stale = db.query(NetworkScan).filter(
        NetworkScan.status.in_([NetworkScanStatus.PENDING, NetworkScanStatus.RUNNING]),
        NetworkScan.created_at < cutoff).all()
    for scan in stale:
        claimed = _aware(scan.started_at)
        if claimed is not None and claimed >= cutoff:
            continue
        scan.status = NetworkScanStatus.FAILED
        scan.completed_at = _now()
        scan.error_message = ("The collector did not finish the scan within 30 minutes." if claimed else
                              "The collector did not pick up the scan within 30 minutes (is it online?).")
    db.commit()
    return len(stale)


# --------------------------------------------------------------------------
# agent side
# --------------------------------------------------------------------------

def collector_config(db: Session, device: Device) -> dict:
    from app.services import network_telemetry_service

    if not device.collector_enabled:
        return {"enabled": False, "monitors": [], "discovery": []}
    monitors = db.query(NetworkMonitor).filter(
        NetworkMonitor.organization_id == device.organization_id, NetworkMonitor.collector_id == device.id,
        NetworkMonitor.enabled.is_(True)).limit(2000).all()
    jobs = db.query(NetworkScan).filter(
        NetworkScan.organization_id == device.organization_id, NetworkScan.collector_id == device.id,
        NetworkScan.status == NetworkScanStatus.PENDING).order_by(NetworkScan.created_at).limit(MAX_ACTIVE_DISCOVERY).all()
    now = _now()
    for job in jobs:
        job.status = NetworkScanStatus.RUNNING
        job.started_at = now
    db.commit()
    return {
        "enabled": True,
        "monitors": [{"id": str(m.id), "type": m.check_type, "target": m.target, "port": m.port,
                      "interval": m.interval_seconds, "timeout_ms": m.timeout_ms, "snmp_profile": m.snmp_profile}
                     for m in monitors],
        "discovery": [{"id": str(j.id), "target_range": j.target_range, "ports": sorted(COMMON_PORTS)} for j in jobs],
        **network_telemetry_service.collector_config(db, device),
    }


def _alert(db: Session, org_id, rule_id: str, label: str, description: str, host: str, key: str,
           first_seen: datetime, enabled_cache: dict) -> bool:
    from app.services.siem_pipeline import enabled_rules
    from app.services.siem_rules import RULES_BY_ID

    if org_id not in enabled_cache:
        enabled_cache[org_id] = {r["id"] for r in enabled_rules(db, org_id)}
    if rule_id not in enabled_cache[org_id]:
        return False
    rule = RULES_BY_ID[rule_id]
    alert = SiemAlert(
        organization_id=org_id, rule_id=rule_id, title=f"{rule['name']}: {label}"[:255],
        description=f"{rule['description']} {description}"[:4000], severity=rule["severity"],
        status=SiemAlertStatus.NEW, dedup_key=hashlib.sha256(key.encode()).hexdigest(), group_label=label[:500],
        event_count=1, host=host[:255], sample_event_ids="[]", first_seen_at=first_seen, last_seen_at=_now(),
    )
    db.add(alert)
    alert_raised(db, alert, rule["name"])
    return True


def _apply_snmp(db: Session, m: NetworkMonitor, snmp: dict, checked: datetime, enabled_cache: dict) -> None:
    m.sys_name = _clean(snmp.get("sys_name"), 255) or None
    m.sys_descr = _clean(snmp.get("sys_descr"), 500) or None
    m.sys_uptime_seconds = snmp.get("sys_uptime_seconds")
    reported = {i["index"]: i for i in snmp.get("interfaces") or []}
    existing = {i.if_index: i for i in db.query(NetworkInterface).filter(NetworkInterface.monitor_id == m.id)}
    gone = [i.id for idx, i in existing.items() if idx not in reported]
    if gone:
        db.query(NetworkInterfaceSample).filter(NetworkInterfaceSample.interface_id.in_(gone)).delete(
            synchronize_session=False)
        db.query(NetworkInterface).filter(NetworkInterface.id.in_(gone)).delete(synchronize_session=False)
    device_label = m.sys_name or m.name
    for idx, data in reported.items():
        iface = existing.get(idx)
        if iface is None:
            iface = NetworkInterface(organization_id=m.organization_id, monitor_id=m.id, if_index=idx,
                                     last_change_at=checked)
            db.add(iface)
            prev_oper = None
        else:
            prev_oper = iface.oper_status
        iface.name = _clean(data.get("name"), 255)
        iface.alias = _clean(data.get("alias"), 255)
        iface.admin_status = data.get("admin_status") or "unknown"
        iface.oper_status = data.get("oper_status") or "unknown"
        iface.speed_bps = data.get("speed_bps")
        for field in ("in_bps", "out_bps", "in_errors_per_min", "out_errors_per_min"):
            setattr(iface, field, data.get(field))
        iface.updated_at = checked
        if prev_oper is not None and prev_oper != iface.oper_status:
            iface.last_change_at = checked
        if iface.oper_status == OPER_UP:
            iface.down_alerted_at = None
        elif (iface.alert_on_down and iface.admin_status == "up" and prev_oper == OPER_UP
              and iface.down_alerted_at is None):
            label = f"host={device_label} interface={iface.name or idx}"
            _alert(db, m.organization_id, "network_interface_down", label,
                   f"Device {device_label} ({m.target}), interface {iface.name or idx}"
                   f"{' (' + iface.alias + ')' if iface.alias else ''} is {iface.oper_status} since about "
                   f"{checked.strftime('%Y-%m-%d %H:%M UTC')}.",
                   device_label, f"network_interface_down|{m.id}|{idx}|{checked.isoformat()}", checked, enabled_cache)
            iface.down_alerted_at = checked
        if data.get("in_bps") is not None or data.get("out_bps") is not None:
            db.flush()
            db.add(NetworkInterfaceSample(organization_id=m.organization_id, interface_id=iface.id, checked_at=checked,
                                          in_bps=data.get("in_bps"), out_bps=data.get("out_bps")))


def ingest_results(db: Session, device: Device, results: list[dict]) -> dict:
    """Apply collector results. Only monitors of this device's organization assigned to it are accepted."""
    if not device.collector_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Collector mode is turned off for this device.")
    ids = {r["monitor_id"] for r in results}
    monitors = {m.id: m for m in db.query(NetworkMonitor).filter(
        NetworkMonitor.id.in_(ids), NetworkMonitor.organization_id == device.organization_id,
        NetworkMonitor.collector_id == device.id)} if ids else {}
    now = _now()
    accepted = rejected = 0
    enabled_cache: dict = {}
    for r in sorted(results, key=lambda x: _aware(x["checked_at"])):
        m = monitors.get(r["monitor_id"])
        if m is None:
            rejected += 1
            continue
        checked = _aware(r["checked_at"])
        if checked > now + FUTURE_SKEW:
            checked = now
        last = _aware(m.last_check_at)
        if last is not None and checked <= last:
            rejected += 1  # duplicate or out of order
            continue
        ok = bool(r["ok"])
        error = None if ok else (_clean(r.get("error"), 300) or "check failed")
        db.add(NetworkMonitorResult(organization_id=m.organization_id, monitor_id=m.id, checked_at=checked, ok=ok,
                                    latency_ms=r.get("latency_ms"), loss_pct=r.get("loss_pct"), error=error))
        m.last_check_at, m.last_latency_ms, m.last_loss_pct, m.last_error = (
            checked, r.get("latency_ms"), r.get("loss_pct"), error)
        if ok:
            m.consecutive_failures = 0
            slow = m.latency_warn_ms is not None and (r.get("latency_ms") or 0) > m.latency_warn_ms
            new_status = "degraded" if slow or (r.get("loss_pct") or 0) > 0 else "up"
        else:
            m.consecutive_failures += 1
            new_status = "down" if m.consecutive_failures >= m.failure_threshold else m.status
        if new_status != m.status:
            m.status = new_status
            m.last_change_at = checked
        if m.status == "down" and m.down_alerted_at is None:
            target = f"{m.target}{':' + str(m.port) if m.port else ''}"
            _alert(db, m.organization_id, "network_monitor_down", f"host={m.name}",
                   f"Monitor {m.name} ({m.check_type} {target}) failed {m.consecutive_failures} consecutive checks "
                   f"from collector {device.display_name or device.hostname}. Last error: {error}.",
                   m.name, f"network_monitor_down|{m.id}|{checked.isoformat()}", checked, enabled_cache)
            m.down_alerted_at = checked
        elif m.status in ("up", "degraded"):
            m.down_alerted_at = None
        if ok and r.get("snmp") and m.check_type == "snmp":
            _apply_snmp(db, m, r["snmp"], checked, enabled_cache)
        accepted += 1
    db.commit()
    return {"accepted": accepted, "rejected": rejected}


def discovery_result(db: Session, device: Device, job_id, hosts: list[dict], error: str | None) -> NetworkScan:
    scan = db.query(NetworkScan).filter(NetworkScan.id == job_id, NetworkScan.organization_id == device.organization_id,
                                        NetworkScan.collector_id == device.id).first()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Discovery job not found.")
    if scan.status != NetworkScanStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Discovery job is {scan.status.value}.")
    network = ipaddress.ip_network(scan.target_range, strict=False)
    if error:
        scan.status = NetworkScanStatus.FAILED
        scan.error_message = _clean(error, 500)
    else:
        seen = set()
        for h in hosts:
            ip = ipaddress.ip_address(h["ip"])
            if ip not in network or ip in seen:
                continue  # never store anything outside the authorized range
            seen.add(ip)
            ports = sorted({p for p in h.get("open_ports") or [] if p in COMMON_PORTS})
            db.add(NetworkHost(scan_id=scan.id, ip_address=str(ip), is_up=True,
                               hostname=_clean(h.get("hostname"), 255) or None, open_ports_json=json.dumps(ports)))
        scan.hosts_up = len(seen)
        scan.status = NetworkScanStatus.COMPLETED
    scan.completed_at = _now()
    db.commit()
    db.refresh(scan)
    return scan


# --------------------------------------------------------------------------
# retention (cron tick)
# --------------------------------------------------------------------------

def purge_expired(db: Session) -> int:
    from app.core.plans import get_plan

    deleted = 0
    for org_id, plan_code in db.query(Organization.id, Organization.plan):
        days = get_plan(plan_code).network_retention_days
        if days is None:
            continue
        cutoff = _now() - timedelta(days=days)
        deleted += db.query(NetworkMonitorResult).filter(
            NetworkMonitorResult.organization_id == org_id, NetworkMonitorResult.checked_at < cutoff
        ).delete(synchronize_session=False)
        deleted += db.query(NetworkInterfaceSample).filter(
            NetworkInterfaceSample.organization_id == org_id, NetworkInterfaceSample.checked_at < cutoff
        ).delete(synchronize_session=False)
    db.commit()
    return deleted
