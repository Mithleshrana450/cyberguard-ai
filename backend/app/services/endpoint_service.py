"""
Endpoint monitoring (Phase 4.5): enrolment tokens, device credentials,
heartbeats, inventory, OS security events forwarded to the SIEM, and offline
detection.

Monitoring only. The server never sends commands to a device: responses carry
nothing but the heartbeat interval and whether an inventory upload is due.

Credentials: enrolment tokens look like `cge_<prefix>_<secret>` and device
credentials `cgd_<prefix>_<secret>`. Only SHA-256 hashes are stored, compared
in constant time; the raw value is shown/returned exactly once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core import tenant_barrier
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.endpoint import Device, DeviceSoftware, EnrollmentToken
from app.models.siem import SiemAlert, SiemAlertStatus, SiemEvent
from app.services.audit_log import record_audit_log

TOKEN_PREFIX = "cge_"
DEVICE_PREFIX = "cgd_"
DEFAULT_INTERVAL = 60
MIN_INTERVAL, MAX_INTERVAL = 30, 3600
OFFLINE_MISSED_BEATS = 5
OFFLINE_MIN_SECONDS = 900
INVENTORY_MAX_AGE = timedelta(hours=24)
MAX_SOFTWARE = 5000
EVENT_FORMATS = ("linux_auth", "windows_security", "json")
PLATFORMS = ("windows", "linux", "macos", "other")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def clean(value, limit: int) -> str:
    return _CONTROL.sub("", str(value or "")).strip()[:limit]


def offline_after(device: Device) -> timedelta:
    return timedelta(seconds=max(OFFLINE_MISSED_BEATS * (device.heartbeat_interval or DEFAULT_INTERVAL),
                                 OFFLINE_MIN_SECONDS))


def device_status(device: Device, now: datetime | None = None) -> str:
    if device.revoked_at is not None:
        return "revoked"
    now = now or _now()
    seen = _aware(device.last_seen_at) or _aware(device.enrolled_at)
    return "online" if seen and now - seen <= offline_after(device) else "offline"


def _parse_secret(raw: str | None, prefix: str) -> str | None:
    raw = (raw or "").strip()
    if not raw.startswith(prefix) or len(raw) > 200 or raw.count("_") < 2:
        return None
    return raw[len(prefix):].split("_", 1)[0]


# --------------------------------------------------------------------------
# enrolment tokens (admin)
# --------------------------------------------------------------------------

def create_token(db: Session, ctx: TenantContext, name: str, expires_in_hours: int,
                 max_uses: int | None) -> tuple[EnrollmentToken, str]:
    prefix = secrets.token_hex(4)
    raw = f"{TOKEN_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"
    token = EnrollmentToken(organization_id=ctx.org_id, name=clean(name, 120) or "Enrolment token", prefix=prefix,
                            token_hash=_hash(raw), max_uses=max_uses,
                            expires_at=_now() + timedelta(hours=expires_in_hours), created_by=ctx.user_id)
    db.add(token)
    record_audit_log(db, ctx.user_id, "endpoint.token_created",
                     details=f"{token.name} ({TOKEN_PREFIX}{prefix}_..., {expires_in_hours} h, "
                             f"{max_uses or 'unlimited'} uses)", organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(token)
    return token, raw


def list_tokens(db: Session, ctx: TenantContext) -> list[EnrollmentToken]:
    return (db.query(EnrollmentToken).filter(EnrollmentToken.organization_id == ctx.org_id)
            .order_by(EnrollmentToken.created_at.desc()).limit(200).all())


def token_state(token: EnrollmentToken, now: datetime | None = None) -> str:
    now = now or _now()
    if token.revoked_at is not None:
        return "revoked"
    if _aware(token.expires_at) <= now:
        return "expired"
    if token.max_uses is not None and token.uses >= token.max_uses:
        return "used_up"
    return "active"


def revoke_token(db: Session, ctx: TenantContext, token_id) -> EnrollmentToken:
    token = get_owned_or_404(db, EnrollmentToken, token_id, ctx, "Enrolment token")
    if token.revoked_at is None:
        token.revoked_at = _now()
        record_audit_log(db, ctx.user_id, "endpoint.token_revoked",
                         details=f"{token.name} ({TOKEN_PREFIX}{token.prefix}_...)", organization_id=ctx.org_id,
                         commit=False)
        db.commit()
        db.refresh(token)
    return token


# --------------------------------------------------------------------------
# enrolment and device auth (agent)
# --------------------------------------------------------------------------

_INVALID_TOKEN = "Invalid, expired, revoked or used-up enrolment token."


def enroll(db: Session, raw_token: str, data: dict, client_ip: str | None) -> tuple[Device, str, bool]:
    """Trade an enrolment token for a device credential. Returns (device, credential, re_enrolled)."""
    prefix = _parse_secret(raw_token, TOKEN_PREFIX)
    token = None
    if prefix:
        token = (db.query(EnrollmentToken).filter(EnrollmentToken.prefix == prefix)
                 .with_for_update().first())
    if token is None or not hmac.compare_digest(token.token_hash, _hash(raw_token.strip())) \
            or token_state(token) != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _INVALID_TOKEN)

    org_id = token.organization_id
    tenant_barrier.enter(db, org_id)
    now = _now()
    cred_prefix = secrets.token_hex(4)
    credential = f"{DEVICE_PREFIX}{cred_prefix}_{secrets.token_urlsafe(32)}"
    device = (db.query(Device).filter(Device.organization_id == org_id, Device.machine_key == data["machine_key"],
                                      Device.revoked_at.is_(None)).first())
    re_enrolled = device is not None
    if device is None:
        from app.services import plan_service

        plan_service.assert_can_add_device(db, org_id)
        device = Device(organization_id=org_id, machine_key=data["machine_key"], enrolled_at=now)
        db.add(device)
    device.hostname = clean(data["hostname"], 255)
    device.platform = data.get("platform") if data.get("platform") in PLATFORMS else "other"
    for field, limit in (("os_name", 120), ("os_version", 120), ("arch", 30), ("agent_version", 30)):
        setattr(device, field, clean(data.get(field), limit))
    device.credential_prefix = cred_prefix
    device.credential_hash = _hash(credential)
    device.enrollment_token_id = token.id
    device.last_seen_at = now
    device.last_ip = client_ip
    device.offline_alerted_at = None
    device.heartbeat_interval = device.heartbeat_interval or DEFAULT_INTERVAL
    token.uses += 1
    token.last_used_at = now
    db.flush()
    # No user is signed in during enrolment: the actor is whoever created the token (it authorised this).
    record_audit_log(db, token.created_by or _org_owner(db, org_id),
                     "endpoint.device_reenrolled" if re_enrolled else "endpoint.device_enrolled",
                     details=f"{device.hostname} ({device.platform}, agent {device.agent_version or '?'}) via token "
                             f"{token.name}; from {client_ip or 'unknown IP'}",
                     organization_id=org_id, commit=False)
    db.commit()
    db.refresh(device)
    return device, credential, re_enrolled


def _org_owner(db: Session, org_id):
    from app.models.organization import OrganizationMember, OrgRole

    member = (db.query(OrganizationMember).filter(OrganizationMember.organization_id == org_id,
                                                  OrganizationMember.role == OrgRole.OWNER).first())
    return member.user_id if member else None


def authenticate_device(db: Session, raw: str | None) -> Device:
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or revoked device credential.")
    prefix = _parse_secret(raw, DEVICE_PREFIX)
    if not prefix:
        raise invalid
    device = db.query(Device).filter(Device.credential_prefix == prefix).first()
    if device is None or device.revoked_at is not None or not hmac.compare_digest(device.credential_hash,
                                                                                  _hash(raw.strip())):
        raise invalid
    tenant_barrier.enter(db, device.organization_id)
    return device


def _touch(device: Device, client_ip: str | None) -> datetime:
    now = _now()
    device.last_seen_at = now
    if client_ip:
        device.last_ip = client_ip
    device.offline_alerted_at = None
    return now


def heartbeat(db: Session, device: Device, data: dict, client_ip: str | None) -> dict:
    _touch(device, client_ip)
    if data.get("agent_version"):
        device.agent_version = clean(data["agent_version"], 30)
    for field in ("cpu_percent", "memory_percent", "cpu_count", "memory_total_mb", "uptime_seconds"):
        if data.get(field) is not None:
            setattr(device, field, data[field])
    if data.get("ip_addresses") is not None:
        device.ip_addresses = json.dumps(data["ip_addresses"])
    if data.get("disks") is not None:
        device.disks = json.dumps(data["disks"])
    if data.get("log_sources") is not None:
        device.log_sources = json.dumps(data["log_sources"])
    db.commit()
    inv = _aware(device.inventory_at)
    return {
        "heartbeat_interval": device.heartbeat_interval,
        "inventory_due": inv is None or _now() - inv > INVENTORY_MAX_AGE,
        "server_time": _now(),
        "collector": bool(device.collector_enabled),
    }


def inventory(db: Session, device: Device, data: dict, client_ip: str | None) -> dict:
    _touch(device, client_ip)
    if data.get("hostname"):
        device.hostname = clean(data["hostname"], 255)
    for field, limit in (("os_name", 120), ("os_version", 120), ("arch", 30)):
        if data.get(field):
            setattr(device, field, clean(data[field], limit))
    for field in ("cpu_count", "memory_total_mb"):
        if data.get(field) is not None:
            setattr(device, field, data[field])
    seen: set[tuple[str, str]] = set()
    rows = []
    for item in data.get("software") or []:
        name, version = clean(item.get("name"), 255), clean(item.get("version"), 120)
        if not name or (name.lower(), version) in seen:
            continue
        seen.add((name.lower(), version))
        rows.append(DeviceSoftware(organization_id=device.organization_id, device_id=device.id, name=name,
                                   version=version, publisher=clean(item.get("publisher"), 255)))
        if len(rows) >= MAX_SOFTWARE:
            break
    db.query(DeviceSoftware).filter(DeviceSoftware.device_id == device.id).delete(synchronize_session=False)
    db.add_all(rows)
    device.software_count = len(rows)
    device.inventory_at = _now()
    db.commit()
    return {"software_stored": len(rows)}


def forward_events(db: Session, device: Device, fmt: str, events: list, client_ip: str | None) -> dict:
    from app.services import siem_pipeline

    if fmt not in EVENT_FORMATS:
        raise HTTPException(422, f"format must be one of {', '.join(EVENT_FORMATS)}.")
    _touch(device, client_ip)
    db.commit()
    result = siem_pipeline.ingest(db, device.organization_id, fmt, events, source=f"agent:{device.hostname}"[:120],
                                  device_id=device.id, default_host=device.hostname)
    if result["accepted"]:
        device.events_received = (device.events_received or 0) + result["accepted"]
        device.last_event_at = _now()
        db.commit()
    return result


# --------------------------------------------------------------------------
# devices (admin)
# --------------------------------------------------------------------------

def list_devices(db: Session, ctx: TenantContext, *, q: str = "", state: str = "", platform: str = "",
                 limit: int = 100, offset: int = 0) -> tuple[list[Device], int]:
    query = db.query(Device).filter(Device.organization_id == ctx.org_id)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter(or_(func.lower(Device.hostname).like(like), func.lower(Device.display_name).like(like),
                                 func.lower(Device.ip_addresses).like(like), func.lower(Device.os_name).like(like)))
    if platform:
        query = query.filter(Device.platform == platform)
    if state == "revoked":
        query = query.filter(Device.revoked_at.is_not(None))
    elif state in ("online", "offline"):
        # Thresholds are per device, so filter in Python (device counts are small per organization).
        rows = [d for d in query.filter(Device.revoked_at.is_(None)).order_by(Device.hostname).all()
                if device_status(d) == state]
        return rows[offset:offset + limit], len(rows)
    total = query.count()
    rows = query.order_by(Device.revoked_at.is_not(None), Device.hostname).offset(offset).limit(limit).all()
    return rows, total


def get_device(db: Session, ctx: TenantContext, device_id) -> Device:
    return get_owned_or_404(db, Device, device_id, ctx, "Device")


def list_software(db: Session, ctx: TenantContext, device_id, q: str = "", limit: int = 500) -> list[DeviceSoftware]:
    device = get_device(db, ctx, device_id)
    query = db.query(DeviceSoftware).filter(DeviceSoftware.device_id == device.id,
                                            DeviceSoftware.organization_id == ctx.org_id)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter(or_(func.lower(DeviceSoftware.name).like(like),
                                 func.lower(DeviceSoftware.publisher).like(like)))
    return query.order_by(func.lower(DeviceSoftware.name)).limit(limit).all()


def recent_events(db: Session, ctx: TenantContext, device_id, limit: int = 50) -> list[SiemEvent]:
    device = get_device(db, ctx, device_id)
    return (db.query(SiemEvent).filter(SiemEvent.organization_id == ctx.org_id, SiemEvent.device_id == device.id)
            .order_by(SiemEvent.event_time.desc()).limit(limit).all())


def update_device(db: Session, ctx: TenantContext, device_id, changes: dict) -> Device:
    device = get_device(db, ctx, device_id)
    details = []
    if "display_name" in changes and changes["display_name"] is not None:
        device.display_name = clean(changes["display_name"], 120)
        details.append(f"name={device.display_name or '(hostname)'}")
    if changes.get("heartbeat_interval") is not None:
        device.heartbeat_interval = max(MIN_INTERVAL, min(MAX_INTERVAL, int(changes["heartbeat_interval"])))
        details.append(f"interval={device.heartbeat_interval}s")
    if details:
        record_audit_log(db, ctx.user_id, "endpoint.device_updated", details=f"{device.hostname}: {', '.join(details)}",
                         organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(device)
    return device


def revoke_device(db: Session, ctx: TenantContext, device_id) -> Device:
    device = get_device(db, ctx, device_id)
    if device.revoked_at is None:
        device.revoked_at = _now()
        device.revoked_by = ctx.user_id
        record_audit_log(db, ctx.user_id, "endpoint.device_revoked", details=f"{device.hostname} ({device.id})",
                         organization_id=ctx.org_id, commit=False)
        db.commit()
        db.refresh(device)
    return device


def delete_device(db: Session, ctx: TenantContext, device_id) -> None:
    device = get_device(db, ctx, device_id)
    if device.revoked_at is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Revoke the device before removing it.")
    db.query(DeviceSoftware).filter(DeviceSoftware.device_id == device.id).delete(synchronize_session=False)
    # SIEM events stay (they are evidence); only the link to the removed device is cleared.
    db.query(SiemEvent).filter(SiemEvent.device_id == device.id).update({SiemEvent.device_id: None},
                                                                       synchronize_session=False)
    record_audit_log(db, ctx.user_id, "endpoint.device_removed", details=f"{device.hostname} ({device.id})",
                     organization_id=ctx.org_id, commit=False)
    db.delete(device)
    db.commit()


def overview(db: Session, ctx: TenantContext) -> dict:
    from app.services import plan_service

    devices = db.query(Device).filter(Device.organization_id == ctx.org_id).all()
    now = _now()
    counts = {"online": 0, "offline": 0, "revoked": 0}
    platforms: dict[str, int] = {}
    stale = 0
    for d in devices:
        state = device_status(d, now)
        counts[state] += 1
        if state != "revoked":
            platforms[d.platform] = platforms.get(d.platform, 0) + 1
            inv = _aware(d.inventory_at)
            if inv is None or now - inv > INVENTORY_MAX_AGE * 2:
                stale += 1
    events_24h = db.query(func.count(SiemEvent.id)).filter(
        SiemEvent.organization_id == ctx.org_id, SiemEvent.device_id.is_not(None),
        SiemEvent.received_at >= now - timedelta(hours=24)).scalar()
    return {
        "total": counts["online"] + counts["offline"], **counts, "by_platform": platforms,
        "stale_inventory": stale, "events_24h": events_24h,
        "limit": plan_service.plan_for(db, ctx.org_id).max_devices,
    }


# --------------------------------------------------------------------------
# offline detection (cron tick)
# --------------------------------------------------------------------------

def check_offline(db: Session) -> int:
    """Raise one 'Endpoint stopped reporting' SIEM alert per offline period per device."""
    from app.services import alert_channels, notifications
    from app.services.siem_pipeline import enabled_rules
    from app.services.siem_rules import RULES_BY_ID

    rule = RULES_BY_ID["endpoint_offline"]
    now = _now()
    raised = 0
    enabled_cache: dict = {}
    silent: dict = {}
    candidates = db.query(Device).filter(Device.revoked_at.is_(None), Device.offline_alerted_at.is_(None)).all()
    for device in candidates:
        if device_status(device, now) != "offline":
            continue
        org = device.organization_id
        if org not in enabled_cache:
            enabled_cache[org] = any(r["id"] == rule["id"] for r in enabled_rules(db, org))
        device.offline_alerted_at = now
        if not enabled_cache[org]:
            continue
        seen = _aware(device.last_seen_at) or _aware(device.enrolled_at)
        name = device.display_name or device.hostname
        db.add(SiemAlert(
            organization_id=org, rule_id=rule["id"], title=f"{rule['name']}: host={name}"[:255],
            description=(f"{rule['description']} Last check-in: {seen.strftime('%Y-%m-%d %H:%M UTC')} "
                         f"from {device.last_ip or 'unknown IP'}; agent {device.agent_version or '?'} on "
                         f"{device.os_name or device.platform}.")[:4000],
            severity=rule["severity"], status=SiemAlertStatus.NEW,
            dedup_key=_hash(f"{rule['id']}|{device.id}|{seen.isoformat()}"), group_label=f"host={name}"[:500],
            event_count=1, host=device.hostname, sample_event_ids="[]", first_seen_at=seen, last_seen_at=now,
        ))
        silent.setdefault(org, []).append((device.id, name))
        raised += 1
    for org, devices in silent.items():
        # Its own kind of notification, so the alert above does not go through alert_raised.
        notifications.notify(
            db, org, notifications.eligible(db, org, "device_offline"), "device_offline",
            f"Device stopped reporting: {devices[0][1]}", "A device stopped reporting", group="offline",
            target_id=devices[0][0], severity=rule["severity"], n=len(devices), many="{n} devices stopped reporting")
        alert_channels.post(db, org, "device_offline", "A device stopped reporting", group="offline",
                            target_id=devices[0][0], severity=rule["severity"], n=len(devices))
    db.commit()
    return raised
