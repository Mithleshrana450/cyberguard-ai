"""
SIEM routes (organization-scoped).

* /siem/alerts, /siem/events - CyberGuard's own sign-in monitoring (pre-4.3).
* /siem/ingest - log shipper endpoint, authenticated by an ingest key.
* /siem/overview, /detections, /logs, /rules, /sources, /demo - Phase 4.3
  log pipeline. Read needs siem:read; triage needs siem:triage; keys, rules
  and demo data need siem:manage.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.permissions import SIEM_MANAGE, SIEM_READ, SIEM_TRIAGE
from app.core.rate_limit import rate_limit
from app.core.redis_client import get_redis
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.organization import OrganizationMember
from app.models.security_event import LoginEvent, SecurityAlert
from app.models.siem import SiemAlert, SiemEvent, SiemRuleSetting
from app.schemas.siem import (
    AlertStatusChange,
    IngestKeyCreate,
    IngestKeyCreated,
    IngestKeyResponse,
    IngestRequest,
    IngestResult,
    LoginEventResponse,
    RuleResponse,
    RuleToggle,
    SecurityAlertResponse,
    SiemAlertDetail,
    SiemAlertList,
    SiemAlertResponse,
    SiemEventDetail,
    SiemEventList,
    SiemOverview,
)
from app.services import siem_pipeline
from app.services.siem_rules import RULES, RULES_BY_ID

router = APIRouter(prefix="/siem", tags=["Mini SIEM"])


@router.get("/alerts", response_model=list[SecurityAlertResponse])
def list_alerts(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    """Alerts belonging to this organization. Platform-level alerts (no
    organization, e.g. brute force against the CyberGuard login itself) are
    shown to platform administrators only."""
    cond = SecurityAlert.organization_id == ctx.org_id
    if ctx.is_platform_admin:
        cond = or_(cond, SecurityAlert.organization_id.is_(None))
    return db.query(SecurityAlert).filter(cond).order_by(SecurityAlert.created_at.desc()).limit(limit).all()


@router.get("/events", response_model=list[LoginEventResponse])
def list_login_events(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    limit: int = Query(100, ge=1, le=200),
):
    """Sign-in events for accounts that are members of this organization.
    Failed attempts against unknown emails carry no user and are platform-level."""
    member_ids = db.query(OrganizationMember.user_id).filter(OrganizationMember.organization_id == ctx.org_id)
    cond = LoginEvent.user_id.in_(member_ids)
    if ctx.is_platform_admin:
        cond = or_(cond, LoginEvent.user_id.is_(None))
    return db.query(LoginEvent).filter(cond).order_by(LoginEvent.created_at.desc()).limit(limit).all()


# =========================================================================
# Phase 4.3 - log ingestion, detections, sources and rules
# =========================================================================

INGEST_MAX_BYTES = 1024 * 1024
INGEST_PER_KEY_PER_MINUTE = 120


async def _read_capped(request: Request) -> bytes:
    """Read the body with a hard cap (chunked uploads carry no Content-Length)."""
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > INGEST_MAX_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Request body too large (max 1 MB).")
    return bytes(body)


def _key_from_headers(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("x-cyberguard-key")


@router.post("/ingest", response_model=IngestResult, dependencies=[Depends(rate_limit("siem_ingest", 600, 60))])
async def ingest_events(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    """Log shipper endpoint. Authenticate with an ingest key (`Authorization: Bearer cgk_...`).

    Body: JSON `{"format": "...", "source": "...", "events": [...]}`, or a text/plain
    body of newline-separated lines with `?format=linux_auth|json&source=...`
    (for `json` each line is one JSON object). At most 500 events per request.
    The organization always comes from the key, never from the request.
    """
    key = siem_pipeline.authenticate_key(db, _key_from_headers(request))
    bucket = f"rl:siem_ingest_key:{key.id}"
    hits = redis_client.incr(bucket)
    if hits == 1:
        redis_client.expire(bucket, 60)
    if hits > INGEST_PER_KEY_PER_MINUTE:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Ingest rate limit for this key exceeded.",
                            headers={"Retry-After": "60"})
    body = await _read_capped(request)
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype in ("text/plain", "application/x-ndjson"):
        fmt = request.query_params.get("format", "linux_auth")
        source = request.query_params.get("source", "")[:120]
        text = body.decode("utf-8", errors="replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if fmt == "linux_auth":
            records = lines
        else:
            records = []
            for ln in lines:
                try:
                    records.append(json.loads(ln))
                except ValueError:
                    records.append(ln)  # reported as a per-event error by the normalizer
    else:
        try:
            payload = IngestRequest.model_validate_json(body)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"Invalid body: {str(exc).splitlines()[0][:200]}")
        fmt, source, records = payload.format, payload.source, payload.events
    return siem_pipeline.ingest(db, key.organization_id, fmt, records, source=source, key_id=key.id)


@router.get("/overview", response_model=SiemOverview)
def siem_overview(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_READ))):
    return siem_pipeline.overview(db, ctx)


def _alert_out(alert: SiemAlert, cls=SiemAlertResponse):
    rule = RULES_BY_ID.get(alert.rule_id, {})
    data = cls.model_validate(alert).model_dump()
    data.update(rule_name=rule.get("name", alert.rule_id), mitre=rule.get("mitre", ""))
    return data


@router.get("/detections", response_model=SiemAlertList)
def list_detections(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    view: str = Query("open", pattern="^(open|closed|all)$"),
    severity: str | None = Query(None, pattern="^(info|low|medium|high|critical)$"),
    rule_id: str | None = Query(None, max_length=60),
    q: str | None = Query(None, max_length=200),
    include_demo: bool = True,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100_000),
):
    query = db.query(SiemAlert).filter(SiemAlert.organization_id == ctx.org_id)
    if view == "open":
        query = query.filter(SiemAlert.status.in_(siem_pipeline.OPEN_STATUSES))
    elif view == "closed":
        query = query.filter(SiemAlert.status.notin_(siem_pipeline.OPEN_STATUSES))
    if severity:
        query = query.filter(SiemAlert.severity == severity)
    if rule_id:
        query = query.filter(SiemAlert.rule_id == rule_id)
    if not include_demo:
        query = query.filter(SiemAlert.is_demo.is_(False))
    if q:
        like = f"%{q.lower()}%"
        query = query.filter(or_(func.lower(SiemAlert.title).like(like), func.lower(SiemAlert.group_label).like(like)))
    total = query.count()
    rows = query.order_by(SiemAlert.last_seen_at.desc()).offset(offset).limit(limit).all()
    return {"items": [_alert_out(a) for a in rows], "total": total}


@router.get("/detections/{alert_id}", response_model=SiemAlertDetail)
def get_detection(alert_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_READ))):
    alert = get_owned_or_404(db, SiemAlert, alert_id, ctx, "Alert")
    data = _alert_out(alert, SiemAlertDetail)
    ids = []
    for raw_id in json.loads(alert.sample_event_ids or "[]"):
        try:
            ids.append(uuid.UUID(raw_id))
        except ValueError:
            continue
    events = (db.query(SiemEvent).filter(SiemEvent.organization_id == ctx.org_id, SiemEvent.id.in_(ids))
              .order_by(SiemEvent.event_time).all()) if ids else []
    data["events"] = [SiemEventDetail.model_validate(e).model_dump() for e in events]
    return data


@router.post("/detections/{alert_id}/status", response_model=SiemAlertResponse)
def change_detection_status(
    alert_id: str, body: AlertStatusChange, db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ, SIEM_TRIAGE)),
):
    return _alert_out(siem_pipeline.change_alert_status(db, ctx, alert_id, body.status, body.note))


@router.post("/detections/{alert_id}/incident", status_code=201)
def escalate_detection(
    alert_id: str, db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ, SIEM_TRIAGE, "incidents:create")),
):
    alert, incident = siem_pipeline.alert_to_incident(db, ctx, alert_id)
    return {"alert": _alert_out(alert), "incident_id": str(incident.id)}


@router.get("/logs", response_model=SiemEventList)
def search_logs(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(SIEM_READ)),
    q: str | None = Query(None, max_length=200),
    category: str | None = Query(None, max_length=30),
    outcome: str | None = Query(None, pattern="^(success|failure|unknown)$"),
    source_type: str | None = Query(None, max_length=30),
    src_ip: str | None = Query(None, max_length=64),
    user_name: str | None = Query(None, max_length=255),
    host: str | None = Query(None, max_length=255),
    hours: int = Query(24, ge=1, le=24 * 90),
    include_demo: bool = True,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=100_000),
):
    query = db.query(SiemEvent).filter(
        SiemEvent.organization_id == ctx.org_id,
        SiemEvent.event_time >= datetime.now(timezone.utc) - timedelta(hours=hours),
    )
    for col, value in ((SiemEvent.category, category), (SiemEvent.outcome, outcome),
                       (SiemEvent.source_type, source_type), (SiemEvent.src_ip, src_ip),
                       (SiemEvent.user_name, user_name), (SiemEvent.host, host)):
        if value:
            query = query.filter(col == value)
    if not include_demo:
        query = query.filter(SiemEvent.is_demo.is_(False))
    if q:
        like = f"%{q.lower()}%"
        query = query.filter(or_(*(func.lower(c).like(like) for c in (
            SiemEvent.message, SiemEvent.user_name, SiemEvent.src_ip, SiemEvent.host, SiemEvent.domain,
            SiemEvent.action))))
    total = query.count()
    rows = query.order_by(SiemEvent.event_time.desc()).offset(offset).limit(limit).all()
    return {"items": rows, "total": total}


@router.get("/logs/{event_id}", response_model=SiemEventDetail)
def get_log(event_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_READ))):
    return get_owned_or_404(db, SiemEvent, event_id, ctx, "Event")


@router.get("/rules", response_model=list[RuleResponse])
def list_rules(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_READ))):
    disabled = {r.rule_id for r in db.query(SiemRuleSetting).filter(
        SiemRuleSetting.organization_id == ctx.org_id, SiemRuleSetting.enabled.is_(False))}
    since = datetime.now(timezone.utc) - timedelta(days=7)
    counts = dict(db.query(SiemAlert.rule_id, func.count(SiemAlert.id)).filter(
        SiemAlert.organization_id == ctx.org_id, SiemAlert.created_at >= since).group_by(SiemAlert.rule_id).all())
    return [
        {"id": r["id"], "name": r["name"], "description": r["description"], "type": r["type"],
         "severity": r["severity"], "mitre": r.get("mitre", ""), "enabled": r["id"] not in disabled,
         "alerts_7d": counts.get(r["id"], 0)}
        for r in RULES
    ]


@router.patch("/rules/{rule_id}", status_code=204)
def toggle_rule(rule_id: str, body: RuleToggle, db: Session = Depends(get_db),
                ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    siem_pipeline.set_rule_enabled(db, ctx, rule_id, body.enabled)


@router.get("/sources", response_model=list[IngestKeyResponse])
def list_sources(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    return siem_pipeline.list_keys(db, ctx)


@router.post("/sources", response_model=IngestKeyCreated, status_code=201)
def create_source(body: IngestKeyCreate, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    key, raw = siem_pipeline.create_key(db, ctx, body.name)
    return {**IngestKeyResponse.model_validate(key).model_dump(), "key": raw}


@router.delete("/sources/{key_id}", response_model=IngestKeyResponse)
def revoke_source(key_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    return siem_pipeline.revoke_key(db, ctx, key_id)


@router.post("/demo", status_code=201)
def seed_demo(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    """Generate DEMO DATA through the real pipeline. Refused in production."""
    return siem_pipeline.seed_demo(db, ctx)


@router.delete("/demo")
def delete_demo(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(SIEM_MANAGE))):
    return siem_pipeline.delete_demo(db, ctx)
