"""
Endpoint monitoring API (Phase 4.5).

Admin routes (organization members, RBAC):
  GET  /endpoints/overview
  GET  /endpoints/devices, /endpoints/devices/{id}, .../software, .../events
  PATCH /endpoints/devices/{id}            (endpoints:manage)
  POST /endpoints/devices/{id}/revoke      (endpoints:manage)
  DELETE /endpoints/devices/{id}           (endpoints:manage, revoked devices only)
  GET/POST /endpoints/tokens, DELETE /endpoints/tokens/{id}   (endpoints:manage)

Agent routes (no user session):
  POST /endpoints/agent/enroll     - enrolment token -> device credential (per-IP rate limit)
  POST /endpoints/agent/heartbeat  - health; returns interval + whether inventory is due
  POST /endpoints/agent/inventory  - OS details and installed software
  POST /endpoints/agent/events     - OS security events -> SIEM pipeline
  POST /endpoints/agent/collector/config    - (collectors) monitors + claimed discovery jobs
  POST /endpoints/agent/collector/results   - (collectors) monitor results
  POST /endpoints/agent/collector/discovery - (collectors) discovery results
  POST /endpoints/agent/collector/syslog    - (collectors) firewall syslog lines from registered senders
  POST /endpoints/agent/collector/flows     - (collectors) five-minute NetFlow/IPFIX summaries
Agents authenticate with `Authorization: Bearer cgd_...`. The organization
always comes from the credential, never from the request. The server never
returns commands for the agent to run.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.permissions import ENDPOINTS_MANAGE, ENDPOINTS_READ
from app.core.rate_limit import get_client_ip, rate_limit
from app.core.redis_client import get_redis
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.schemas.endpoint import (
    AgentEventsRequest,
    DeviceEvent,
    DeviceList,
    DeviceResponse,
    DeviceUpdate,
    EndpointOverview,
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    InventoryRequest,
    SoftwareResponse,
    TokenCreate,
    TokenCreated,
    TokenResponse,
)
from app.schemas.network import AgentDiscoveryRequest, AgentFlowsRequest, AgentResultsRequest, AgentSyslogRequest
from app.schemas.siem import IngestResult
from app.services import endpoint_service as svc
from app.services import network_monitor_service as netsvc
from app.services import network_telemetry_service as telemetry

router = APIRouter(prefix="/endpoints", tags=["Endpoints"])

MAX_AGENT_BODY = 1024 * 1024
# Per-device request budgets (per minute unless noted).
PER_DEVICE = {"heartbeat": (20, 60), "inventory": (10, 3600), "events": (60, 60),
              "collector_config": (30, 60), "collector_results": (60, 60), "collector_discovery": (30, 3600),
              "collector_syslog": (120, 60), "collector_flows": (30, 60)}


# ---------------------------------------------------------------- helpers

async def _body(request: Request, model: type[BaseModel]):
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_AGENT_BODY:
            raise HTTPException(413, "Request body too large (max 1 MB).")
    try:
        return model.model_validate_json(bytes(body))
    except (ValidationError, ValueError) as exc:
        first = str(exc).splitlines()[0][:200] if str(exc) else "invalid JSON"
        raise HTTPException(422, f"Invalid body: {first}")


def _bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else None


def _device_budget(redis_client, device_id, kind: str) -> None:
    limit, window = PER_DEVICE[kind]
    bucket = f"rl:endpoint_{kind}:{device_id}"
    hits = redis_client.incr(bucket)
    if hits == 1:
        redis_client.expire(bucket, window)
    if hits > limit:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, f"Too many {kind} requests from this device.",
                            headers={"Retry-After": str(window)})


def _device_out(device) -> dict:
    data = DeviceResponse.model_validate(device).model_dump()
    data["status"] = svc.device_status(device)
    return data


def _token_out(row, cls=TokenResponse, **extra) -> dict:
    fields = {c: getattr(row, c) for c in TokenResponse.model_fields if c != "state"}
    data = cls.model_validate({**fields, **extra}).model_dump()
    data["state"] = svc.token_state(row)
    return data


# ---------------------------------------------------------------- agent

@router.post("/agent/enroll", response_model=EnrollResponse, status_code=201,
             dependencies=[Depends(rate_limit("endpoint_enroll", 20, 600))])
async def agent_enroll(request: Request, db: Session = Depends(get_db)):
    payload = await _body(request, EnrollRequest)
    device, credential, re_enrolled = svc.enroll(db, payload.token, payload.model_dump(exclude={"token"}),
                                                 get_client_ip(request))
    return {"device_id": device.id, "credential": credential, "heartbeat_interval": device.heartbeat_interval,
            "re_enrolled": re_enrolled}


@router.post("/agent/heartbeat", response_model=HeartbeatResponse)
async def agent_heartbeat(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "heartbeat")
    payload = await _body(request, HeartbeatRequest)
    return svc.heartbeat(db, device, payload.model_dump(exclude_none=True, mode="json"), get_client_ip(request))


@router.post("/agent/inventory")
async def agent_inventory(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "inventory")
    payload = await _body(request, InventoryRequest)
    return svc.inventory(db, device, payload.model_dump(), get_client_ip(request))


@router.post("/agent/events", response_model=IngestResult)
async def agent_events(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "events")
    payload = await _body(request, AgentEventsRequest)
    return svc.forward_events(db, device, payload.format, payload.events, get_client_ip(request))


class _ListenerStatus(BaseModel):
    syslog: str | None = Field(default=None, max_length=300)
    flow: str | None = Field(default=None, max_length=300)


class _CollectorPoll(BaseModel):
    agent_version: str | None = None
    listeners: _ListenerStatus | None = None  # Phase 4.6b: listener errors (e.g. port in use), None when fine


@router.post("/agent/collector/config")
async def agent_collector_config(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    """Monitors assigned to this collector and newly claimed discovery jobs (check definitions only)."""
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "collector_config")
    poll = await _body(request, _CollectorPoll)
    svc._touch(device, get_client_ip(request))
    if poll.listeners is not None:
        telemetry.listener_status(db, device, poll.listeners.syslog, poll.listeners.flow)
    return netsvc.collector_config(db, device)


@router.post("/agent/collector/results")
async def agent_collector_results(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "collector_results")
    payload = await _body(request, AgentResultsRequest)
    svc._touch(device, get_client_ip(request))
    return netsvc.ingest_results(db, device, [r.model_dump() for r in payload.results])


@router.post("/agent/collector/discovery")
async def agent_collector_discovery(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "collector_discovery")
    payload = await _body(request, AgentDiscoveryRequest)
    svc._touch(device, get_client_ip(request))
    scan = netsvc.discovery_result(db, device, payload.job_id, [h.model_dump() for h in payload.hosts], payload.error)
    return {"job_id": str(scan.id), "status": scan.status.value, "hosts_up": scan.hosts_up}


@router.post("/agent/collector/syslog")
async def agent_collector_syslog(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "collector_syslog")
    payload = await _body(request, AgentSyslogRequest)
    svc._touch(device, get_client_ip(request))
    return telemetry.ingest_syslog(db, device, [m.model_dump(mode="json") for m in payload.messages], payload.dropped)


@router.post("/agent/collector/flows")
async def agent_collector_flows(request: Request, db: Session = Depends(get_db), redis_client=Depends(get_redis)):
    device = svc.authenticate_device(db, _bearer(request))
    _device_budget(redis_client, device.id, "collector_flows")
    payload = await _body(request, AgentFlowsRequest)
    svc._touch(device, get_client_ip(request))
    return telemetry.ingest_flows(db, device, [b.model_dump() for b in payload.buckets])


# ---------------------------------------------------------------- admin

@router.get("/overview", response_model=EndpointOverview)
def endpoints_overview(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ENDPOINTS_READ))):
    return {**svc.overview(db, ctx), "download_url": settings.AGENT_DOWNLOAD_URL}


@router.get("/devices", response_model=DeviceList)
def list_devices(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(ENDPOINTS_READ)),
    q: str = Query("", max_length=200),
    state: str = Query("", pattern="^(|online|offline|revoked)$"),
    platform: str = Query("", pattern="^(|windows|linux|macos|other)$"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    rows, total = svc.list_devices(db, ctx, q=q, state=state, platform=platform, limit=limit, offset=offset)
    return {"items": [_device_out(d) for d in rows], "total": total}


@router.get("/devices/{device_id}", response_model=DeviceResponse)
def get_device(device_id: uuid.UUID, db: Session = Depends(get_db),
               ctx: TenantContext = Depends(require_perm(ENDPOINTS_READ))):
    return _device_out(svc.get_device(db, ctx, device_id))


@router.get("/devices/{device_id}/software", response_model=list[SoftwareResponse])
def device_software(device_id: uuid.UUID, q: str = Query("", max_length=200), db: Session = Depends(get_db),
                    ctx: TenantContext = Depends(require_perm(ENDPOINTS_READ))):
    return svc.list_software(db, ctx, device_id, q)


@router.get("/devices/{device_id}/events", response_model=list[DeviceEvent])
def device_events(device_id: uuid.UUID, limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(ENDPOINTS_READ))):
    return svc.recent_events(db, ctx, device_id, limit)


@router.patch("/devices/{device_id}", response_model=DeviceResponse)
def update_device(device_id: uuid.UUID, payload: DeviceUpdate, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    return _device_out(svc.update_device(db, ctx, device_id, payload.model_dump(exclude_unset=True)))


@router.post("/devices/{device_id}/revoke", response_model=DeviceResponse)
def revoke_device(device_id: uuid.UUID, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    return _device_out(svc.revoke_device(db, ctx, device_id))


@router.delete("/devices/{device_id}", status_code=204)
def delete_device(device_id: uuid.UUID, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    svc.delete_device(db, ctx, device_id)
    return Response(status_code=204)


@router.get("/tokens", response_model=list[TokenResponse])
def list_tokens(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    return [_token_out(t) for t in svc.list_tokens(db, ctx)]


@router.post("/tokens", response_model=TokenCreated, status_code=201)
def create_token(payload: TokenCreate, db: Session = Depends(get_db),
                 ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    token, raw = svc.create_token(db, ctx, payload.name, payload.expires_in_hours, payload.max_uses)
    return _token_out(token, TokenCreated, token=raw, download_url=settings.AGENT_DOWNLOAD_URL)


@router.delete("/tokens/{token_id}", response_model=TokenResponse)
def revoke_token(token_id: uuid.UUID, db: Session = Depends(get_db),
                 ctx: TenantContext = Depends(require_perm(ENDPOINTS_MANAGE))):
    return _token_out(svc.revoke_token(db, ctx, token_id))
