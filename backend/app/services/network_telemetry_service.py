"""
Firewall syslog and NetFlow/IPFIX through collectors (Phase 4.6b).

An admin registers *sources*: the firewalls and routers allowed to send to a
collector, by private IP or CIDR. The collector listens (syslog UDP/TCP, flow
UDP), drops packets from anyone else before parsing, and forwards:

  * syslog lines -> parsed here by the SIEM `firewall` format and stored as SIEM
    events (the organization's daily ingest cap and detection rules apply);
  * five-minute flow summaries -> traffic totals by direction, the top
    conversations, plus three bounded lists used for detection: external IPs
    (checked against the organization's indicator store), probe fan-out per
    source (scans) and outbound volume per internal host.

Detections become ordinary SIEM events (category "network") so the normal
rules raise and merge alerts. Nothing is estimated: when an exporter samples
traffic, the sampling rate is stored and shown instead of scaling the numbers.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.endpoint import Device
from app.models.network import NetworkFlowBucket, NetworkFlowRecord, TelemetrySource
from app.models.organization import Organization
from app.models.siem import SiemEvent
from app.services.audit_log import record_audit_log
from app.services.network_monitor_service import _clean, _collector_for
from app.services.siem_firewall import FIREWALL_FORMATS
from app.services.siem_rules import is_internal

KINDS = ("syslog", "flow")
BUCKET_SECONDS = 300
MAX_BUCKET_AGE = timedelta(days=2)
FUTURE_SKEW = timedelta(minutes=5)
DEFAULT_OUTBOUND_MB = 1000
SCAN_VERTICAL_PORTS = 25   # probe flows to this many ports of one host in 5 minutes
SCAN_HORIZONTAL_HOSTS = 50  # probe flows to this many hosts on one port in 5 minutes
MAX_TIMELINE_POINTS = 144
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmpv6", 132: "sctp"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def direction(src: str, dst: str) -> str:
    s, d = is_internal(src), is_internal(dst)
    if s and d:
        return "internal"
    if s:
        return "out"
    if d:
        return "in"
    return "external"


# --------------------------------------------------------------------------
# sources (admin)
# --------------------------------------------------------------------------

def validate_address(value: str) -> str:
    """A private IP address or CIDR (IPv4 /16 or narrower, IPv6 /48 or narrower)."""
    try:
        net = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError:
        raise HTTPException(422, "Enter the sender's IP address or a network in CIDR form, e.g. 192.168.1.1 or "
                                 "10.0.0.0/24.")
    addr = net.network_address
    if addr.is_loopback or addr.is_link_local or not is_internal(str(addr)) or \
            not is_internal(str(net.broadcast_address)):
        raise HTTPException(422, "Senders must be on a private network (10.x, 172.16-31.x, 192.168.x or IPv6 ULA): "
                                 "the collector listens inside your network.")
    if net.prefixlen < (16 if net.version == 4 else 48):
        raise HTTPException(422, "That network is too wide. Use a single address or a range of /16 or smaller.")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _format(kind: str, value) -> str:
    value = (value or "auto") if kind == "syslog" else "auto"
    if value not in FIREWALL_FORMATS:
        raise HTTPException(422, f"Format must be one of: {', '.join(FIREWALL_FORMATS)}.")
    return value


def _outbound(kind: str, value, default=None):
    if kind != "flow":
        return None
    if value is None:
        return default
    try:
        mb = int(value)
    except (TypeError, ValueError):
        raise HTTPException(422, "The outbound alert threshold must be a whole number of megabytes.")
    if mb == 0:
        return None
    if not 10 <= mb <= 1_000_000:
        raise HTTPException(422, "The outbound alert threshold must be between 10 MB and 1,000,000 MB (or 0 for off).")
    return mb


def list_sources(db: Session, ctx: TenantContext, kind: str = "") -> list[TelemetrySource]:
    q = db.query(TelemetrySource).filter(TelemetrySource.organization_id == ctx.org_id)
    if kind in KINDS:
        q = q.filter(TelemetrySource.kind == kind)
    return q.order_by(TelemetrySource.kind, TelemetrySource.name).all()


def _duplicate(db: Session, org_id, collector_id, kind: str, address: str, exclude=None) -> bool:
    q = db.query(TelemetrySource.id).filter(
        TelemetrySource.organization_id == org_id, TelemetrySource.collector_id == collector_id,
        TelemetrySource.kind == kind, TelemetrySource.address == address)
    if exclude is not None:
        q = q.filter(TelemetrySource.id != exclude)
    return q.first() is not None


def create_source(db: Session, ctx: TenantContext, data: dict) -> TelemetrySource:
    from app.services import plan_service

    kind = data.get("kind")
    if kind not in KINDS:
        raise HTTPException(422, "Type must be 'syslog' or 'flow'.")
    collector = _collector_for(db, ctx, data.get("collector_id"))
    address = validate_address(data.get("address"))
    if _duplicate(db, ctx.org_id, collector.id, kind, address):
        raise HTTPException(status.HTTP_409_CONFLICT, "This sender is already registered on that collector.")
    plan_service.assert_can_add_telemetry_source(db, ctx.org_id)
    name = _clean(data.get("name"), 120) or f"{'Firewall' if kind == 'syslog' else 'Flow exporter'} {address}"
    src = TelemetrySource(
        organization_id=ctx.org_id, collector_id=collector.id, kind=kind, name=name, address=address,
        syslog_format=_format(kind, data.get("syslog_format")),
        outbound_alert_mb=_outbound(kind, data.get("outbound_alert_mb"), DEFAULT_OUTBOUND_MB),
        enabled=True, created_by=ctx.user_id,
    )
    db.add(src)
    db.flush()
    record_audit_log(db, ctx.user_id, "network.source_created",
                     details=f"{kind} {address} on {collector.hostname} ({src.id})", organization_id=ctx.org_id,
                     commit=False)
    db.commit()
    db.refresh(src)
    return src


def update_source(db: Session, ctx: TenantContext, source_id, changes: dict) -> TelemetrySource:
    src = get_owned_or_404(db, TelemetrySource, source_id, ctx, "Source")
    if "collector_id" in changes and changes["collector_id"] is not None:
        src.collector_id = _collector_for(db, ctx, changes["collector_id"]).id
    if changes.get("address") is not None:
        src.address = validate_address(changes["address"])
    if _duplicate(db, ctx.org_id, src.collector_id, src.kind, src.address, exclude=src.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "This sender is already registered on that collector.")
    if changes.get("name") is not None:
        src.name = _clean(changes["name"], 120) or src.name
    if "syslog_format" in changes and changes["syslog_format"] is not None:
        src.syslog_format = _format(src.kind, changes["syslog_format"])
    if "outbound_alert_mb" in changes:
        src.outbound_alert_mb = _outbound(src.kind, changes["outbound_alert_mb"])
    if changes.get("enabled") is not None:
        src.enabled = bool(changes["enabled"])
    record_audit_log(db, ctx.user_id, "network.source_updated",
                     details=f"{src.kind} {src.address} ({src.id}): {', '.join(sorted(changes))}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(src)
    return src


def delete_source(db: Session, ctx: TenantContext, source_id) -> None:
    src = get_owned_or_404(db, TelemetrySource, source_id, ctx, "Source")
    db.query(NetworkFlowRecord).filter(NetworkFlowRecord.source_id == src.id).delete(synchronize_session=False)
    db.query(NetworkFlowBucket).filter(NetworkFlowBucket.source_id == src.id).delete(synchronize_session=False)
    record_audit_log(db, ctx.user_id, "network.source_deleted", details=f"{src.kind} {src.address} ({src.id})",
                     organization_id=ctx.org_id, commit=False)
    db.delete(src)
    db.commit()


def set_ports(db: Session, ctx: TenantContext, device: Device, syslog_port: int | None, flow_port: int | None) -> None:
    new_syslog = device.collector_syslog_port if syslog_port is None else syslog_port
    new_flow = device.collector_flow_port if flow_port is None else flow_port
    for p in (new_syslog, new_flow):
        if not 1024 <= int(p) <= 65535:
            raise HTTPException(422, "Listener ports must be between 1024 and 65535 (the agent does not run as root).")
    if new_syslog == new_flow:
        raise HTTPException(422, "Syslog and flow need different ports.")
    if (new_syslog, new_flow) != (device.collector_syslog_port, device.collector_flow_port):
        device.collector_syslog_port, device.collector_flow_port = new_syslog, new_flow
        record_audit_log(db, ctx.user_id, "network.collector_ports",
                         details=f"{device.hostname}: syslog {new_syslog}, flow {new_flow}", organization_id=ctx.org_id,
                         commit=False)


def source_counts(db: Session, org_id) -> dict:
    rows = db.query(TelemetrySource.collector_id, func.count(TelemetrySource.id)).filter(
        TelemetrySource.organization_id == org_id).group_by(TelemetrySource.collector_id).all()
    return {str(k): v for k, v in rows if k}


# --------------------------------------------------------------------------
# agent side
# --------------------------------------------------------------------------

def collector_config(db: Session, device: Device) -> dict:
    """Listener settings for the collector: only enabled sources assigned to it."""
    rows = db.query(TelemetrySource).filter(
        TelemetrySource.organization_id == device.organization_id, TelemetrySource.collector_id == device.id,
        TelemetrySource.enabled.is_(True)).limit(500).all()
    return {
        "syslog": {"port": device.collector_syslog_port,
                   "sources": [{"id": str(s.id), "address": s.address, "format": s.syslog_format}
                               for s in rows if s.kind == "syslog"]},
        "flow": {"port": device.collector_flow_port,
                 "exporters": [{"id": str(s.id), "address": s.address} for s in rows if s.kind == "flow"]},
    }


LISTENER_PREFIX = "Collector listener: "


def listener_status(db: Session, device: Device, syslog_error: str | None, flow_error: str | None) -> None:
    """Show a listener problem the collector reported (e.g. port in use) on its sources; clear it when fixed."""
    rows = db.query(TelemetrySource).filter(TelemetrySource.organization_id == device.organization_id,
                                            TelemetrySource.collector_id == device.id).all()
    for src in rows:
        error = syslog_error if src.kind == "syslog" else flow_error
        if error:
            src.last_error = (LISTENER_PREFIX + _clean(error, 250))[:300]
        elif (src.last_error or "").startswith(LISTENER_PREFIX):
            src.last_error = None
    db.commit()


def _device_sources(db: Session, device: Device, kind: str) -> dict[str, TelemetrySource]:
    rows = db.query(TelemetrySource).filter(
        TelemetrySource.organization_id == device.organization_id, TelemetrySource.collector_id == device.id,
        TelemetrySource.kind == kind, TelemetrySource.enabled.is_(True)).all()
    return {str(s.id): s for s in rows}


def _sender_allowed(src: TelemetrySource, sender: str) -> bool:
    try:
        return ipaddress.ip_address(sender) in ipaddress.ip_network(src.address, strict=False)
    except ValueError:
        return False


def ingest_syslog(db: Session, device: Device, messages: list[dict], dropped: dict | None = None) -> dict:
    from app.services import siem_pipeline

    if not device.collector_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Collector mode is turned off for this device.")
    sources = _device_sources(db, device, "syslog")
    grouped: dict[str, list[dict]] = defaultdict(list)
    rejected = 0
    for m in messages:
        src = sources.get(str(m.get("source_id")))
        if src is None or not _sender_allowed(src, m.get("sender", "")):
            rejected += 1
            continue
        grouped[str(src.id)].append({"line": m["line"], "format": src.syslog_format, "sender": m["sender"]})
    now = _now()
    for sid, n in (dropped or {}).items():
        if sid in sources and isinstance(n, int) and n > 0:
            sources[sid].dropped_total = (sources[sid].dropped_total or 0) + n
            sources[sid].last_error = f"The collector dropped {n} messages (rate or queue limit) at {now:%Y-%m-%d %H:%M} UTC."
    stats = {"accepted": 0, "rejected": rejected, "alerts_created": 0}
    for sid, records in grouped.items():
        src = sources[sid]
        try:
            res = siem_pipeline.ingest(db, device.organization_id, "firewall", records,
                                       source=f"syslog:{src.name}"[:120])
        except HTTPException as exc:
            src.last_error = str(exc.detail)[:300]
            db.commit()
            raise
        src.received_total = (src.received_total or 0) + res["accepted"]
        src.last_received_at = now
        stats["accepted"] += res["accepted"]
        stats["rejected"] += res["rejected"]
        stats["alerts_created"] += res.get("alerts_created", 0)
    db.commit()
    return stats


def _bucket_start(value: datetime) -> datetime:
    start = _aware(value)
    now = _now()
    if start > now + FUTURE_SKEW or start < now - MAX_BUCKET_AGE:
        raise ValueError("bucket time out of range")
    if int(start.timestamp()) % BUCKET_SECONDS or start.microsecond:
        raise ValueError("bucket start must be aligned to 5 minutes")
    return start


def _event(org_id, src: TelemetrySource, when: datetime, received: datetime, **kw) -> SiemEvent:
    raw = kw.pop("raw")
    return SiemEvent(organization_id=org_id, received_at=received, event_time=when, source=f"netflow:{src.name}"[:120],
                     source_type="netflow", category="network", outcome="unknown", host=src.name[:255],
                     raw=json.dumps(raw, separators=(",", ":"))[:8000], **kw)


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n} B"


def ingest_flows(db: Session, device: Device, buckets: list[dict]) -> dict:
    from app.services import ioc_service, siem_pipeline

    if not device.collector_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Collector mode is turned off for this device.")
    sources = _device_sources(db, device, "flow")
    org = device.organization_id
    received = _now()
    stats = {"accepted": 0, "duplicates": 0, "rejected": 0, "events": 0, "alerts_created": 0}
    events: list[SiemEvent] = []
    for b in buckets:
        src = sources.get(str(b["source_id"]))
        try:
            start = _bucket_start(b["start"])
        except ValueError:
            stats["rejected"] += 1
            continue
        if src is None:
            stats["rejected"] += 1
            continue
        if db.query(NetworkFlowBucket.id).filter(NetworkFlowBucket.source_id == src.id,
                                                 NetworkFlowBucket.bucket_start == start).first():
            stats["duplicates"] += 1
            continue
        t = b["totals"]
        db.add(NetworkFlowBucket(
            organization_id=org, source_id=src.id, bucket_start=start, bytes_in=t["bytes_in"], bytes_out=t["bytes_out"],
            bytes_internal=t["bytes_internal"], bytes_external=t["bytes_external"], packets=t["packets"],
            flows=t["flows"], conversations=t["conversations"], sampling_interval=b.get("sampling_interval"),
        ))
        for r in b.get("records") or []:
            db.add(NetworkFlowRecord(
                organization_id=org, source_id=src.id, bucket_start=start, src_ip=r["src_ip"], dst_ip=r["dst_ip"],
                dst_port=r.get("dst_port"), protocol=r["protocol"], direction=direction(r["src_ip"], r["dst_ip"]),
                bytes=r["bytes"], packets=r["packets"], flows=r["flows"],
            ))
        end = start + timedelta(seconds=BUCKET_SECONDS)
        events.extend(_flow_detections(db, org, src, b, end, received, ioc_service))
        src.last_received_at = received
        src.received_total = (src.received_total or 0) + int(t["flows"])
        src.sampling_interval = b.get("sampling_interval")
        if b.get("dropped"):
            src.dropped_total = (src.dropped_total or 0) + int(b["dropped"])
        stats["accepted"] += 1
    for e in events:
        db.add(e)
    db.commit()
    stats["events"] = len(events)
    if events:
        res = siem_pipeline.detect(db, org, events)
        stats["alerts_created"] = res.get("alerts_created", 0)
    return stats


def _flow_detections(db: Session, org, src: TelemetrySource, b: dict, end: datetime, received: datetime,
                     ioc_service) -> list[SiemEvent]:
    out: list[SiemEvent] = []
    # 1. external addresses seen in this bucket that are in the organization's indicator store
    ext = {e["ip"]: e for e in b.get("external_ips") or [] if not is_internal(e["ip"])}
    keys = {}
    for ip in ext:
        for key, _ in ioc_service.siem_candidates("dst_ip", ip.lower()):
            keys[key] = ip
    key_list = list(keys)
    hits = {}
    for i in range(0, len(key_list), 2000):
        hits.update(ioc_service.matching_iocs(db, org, key_list[i:i + 2000]))
    for key in hits:
        e = ext[keys[key]]
        peer = (e.get("peers") or [None])[0]
        port = (e.get("ports") or [None])[0]
        out.append(_event(org, src, end, received, action="flow", severity="medium", src_ip=peer, dst_ip=e["ip"],
                          dst_port=port, message=(
                              f"Traffic between {', '.join(e.get('peers') or ['?'])} and {e['ip']}: "
                              f"{_fmt_bytes(e['bytes'])} in {e['flows']} flows"
                              f"{' (ports ' + ', '.join(map(str, e.get('ports') or [])) + ')' if e.get('ports') else ''} "
                              f"in the 5 minutes to {end:%H:%M} UTC."), raw={"external_ip": e}))
    # 2. probe fan-out (scans)
    for s in b.get("scanners") or []:
        vertical = s.get("max_ports_one_host", 0) >= SCAN_VERTICAL_PORTS
        horizontal = s.get("max_hosts_one_port", 0) >= SCAN_HORIZONTAL_HOSTS
        if not (vertical or horizontal):
            continue
        internal = is_internal(s["src_ip"])
        what = (f"{s['max_ports_one_host']} ports of {s.get('target_host') or 'one host'}" if vertical else
                f"{s['max_hosts_one_port']} hosts on port {s.get('target_port')}")
        out.append(_event(org, src, end, received, action="scan_activity", severity="high" if internal else "medium",
                          src_ip=s["src_ip"], dst_ip=s.get("target_host") if vertical else None,
                          dst_port=None if vertical else s.get("target_port"),
                          message=f"{s['src_ip']} sent probe flows (3 packets or fewer) to {what} in the 5 minutes "
                                  f"to {end:%H:%M} UTC ({s.get('flows', 0)} probe flows).", raw={"scanner": s}))
    # 3. outbound volume per internal host
    limit = src.outbound_alert_mb
    if limit:
        for o in b.get("outbound") or []:
            if not is_internal(o["src_ip"]) or o["bytes"] < limit * 1_000_000:
                continue
            out.append(_event(org, src, end, received, action="large_outbound", severity="medium", src_ip=o["src_ip"],
                              dst_ip=o.get("top_dst"), message=(
                                  f"{o['src_ip']} sent {_fmt_bytes(o['bytes'])} to the internet in the 5 minutes to "
                                  f"{end:%H:%M} UTC (threshold {limit} MB)"
                                  + (f"; most to {o['top_dst']} ({_fmt_bytes(o.get('top_dst_bytes', 0))})."
                                     if o.get("top_dst") else ".")), raw={"outbound": o}))
    return out


# --------------------------------------------------------------------------
# traffic views
# --------------------------------------------------------------------------

def _source_filter(db: Session, ctx: TenantContext, source_id) -> uuid.UUID | None:
    if not source_id:
        return None
    src = get_owned_or_404(db, TelemetrySource, source_id, ctx, "Source")
    return src.id


def traffic(db: Session, ctx: TenantContext, hours: int, source_id=None) -> dict:
    hours = max(1, min(168, int(hours)))
    sid = _source_filter(db, ctx, source_id)
    since = _now() - timedelta(hours=hours)
    q = db.query(NetworkFlowBucket).filter(NetworkFlowBucket.organization_id == ctx.org_id,
                                           NetworkFlowBucket.bucket_start >= since)
    if sid:
        q = q.filter(NetworkFlowBucket.source_id == sid)
    rows = q.all()
    step = max(BUCKET_SECONDS, -(-hours * 3600 // MAX_TIMELINE_POINTS // BUCKET_SECONDS) * BUCKET_SECONDS)
    points: dict[int, dict] = {}
    totals = {"bytes_in": 0, "bytes_out": 0, "bytes_internal": 0, "bytes_external": 0, "packets": 0, "flows": 0}
    sampling = set()
    for r in rows:
        ts = int(_aware(r.bucket_start).timestamp()) // step * step
        p = points.setdefault(ts, {k: 0 for k in ("bytes_in", "bytes_out", "bytes_internal", "bytes_external")})
        for k in p:
            p[k] += getattr(r, k)
        for k in totals:
            totals[k] += getattr(r, k)
        if r.sampling_interval and r.sampling_interval > 1:
            sampling.add(r.sampling_interval)
    timeline = [{"at": datetime.fromtimestamp(ts, timezone.utc), **{k: v * 8 / step for k, v in p.items()}}
                for ts, p in sorted(points.items())]

    rq = db.query(NetworkFlowRecord).filter(NetworkFlowRecord.organization_id == ctx.org_id,
                                            NetworkFlowRecord.bucket_start >= since)
    if sid:
        rq = rq.filter(NetworkFlowRecord.source_id == sid)

    def top(*cols):
        return (rq.with_entities(*cols, func.sum(NetworkFlowRecord.bytes), func.sum(NetworkFlowRecord.flows))
                .group_by(*cols).order_by(func.sum(NetworkFlowRecord.bytes).desc()).limit(10).all())

    covered = rq.with_entities(func.sum(NetworkFlowRecord.bytes)).scalar() or 0
    all_bytes = sum(totals[k] for k in ("bytes_in", "bytes_out", "bytes_internal", "bytes_external"))
    return {
        "hours": hours, "step_seconds": step, "timeline": timeline, "totals": totals,
        "top_sources": [{"ip": ip, "bytes": int(b or 0), "flows": int(f or 0), "internal": is_internal(ip)}
                        for ip, b, f in top(NetworkFlowRecord.src_ip)],
        "top_destinations": [{"ip": ip, "bytes": int(b or 0), "flows": int(f or 0), "internal": is_internal(ip)}
                             for ip, b, f in top(NetworkFlowRecord.dst_ip)],
        "top_ports": [{"port": port, "protocol": PROTO_NAMES.get(proto, str(proto)), "bytes": int(b or 0),
                       "flows": int(f or 0)} for port, proto, b, f in top(NetworkFlowRecord.dst_port,
                                                                          NetworkFlowRecord.protocol)],
        "coverage_pct": round(100 * covered / all_bytes, 1) if all_bytes else None,
        "sampling_intervals": sorted(sampling),
        "buckets": len(rows),
    }


def flows(db: Session, ctx: TenantContext, hours: int, source_id=None, ip: str = "", port: int | None = None,
          limit: int = 200) -> list[NetworkFlowRecord]:
    hours = max(1, min(168, int(hours)))
    q = db.query(NetworkFlowRecord).filter(NetworkFlowRecord.organization_id == ctx.org_id,
                                           NetworkFlowRecord.bucket_start >= _now() - timedelta(hours=hours))
    sid = _source_filter(db, ctx, source_id)
    if sid:
        q = q.filter(NetworkFlowRecord.source_id == sid)
    if ip:
        q = q.filter((NetworkFlowRecord.src_ip == ip) | (NetworkFlowRecord.dst_ip == ip))
    if port:
        q = q.filter(NetworkFlowRecord.dst_port == port)
    return q.order_by(NetworkFlowRecord.bytes.desc()).limit(max(1, min(500, limit))).all()


def purge_expired(db: Session) -> int:
    from app.core.plans import get_plan

    deleted = 0
    for org_id, plan_code in db.query(Organization.id, Organization.plan):
        days = get_plan(plan_code).network_retention_days
        if days is None:
            continue
        cutoff = _now() - timedelta(days=days)
        deleted += db.query(NetworkFlowRecord).filter(
            NetworkFlowRecord.organization_id == org_id, NetworkFlowRecord.bucket_start < cutoff
        ).delete(synchronize_session=False)
        deleted += db.query(NetworkFlowBucket).filter(
            NetworkFlowBucket.organization_id == org_id, NetworkFlowBucket.bucket_start < cutoff
        ).delete(synchronize_session=False)
    db.commit()
    return deleted
