"""
Network monitoring API.

Discovery:
  POST /network/scan            - with `collector_id`: queue a discovery job for that collector
                                  (private ranges up to /24, explicit authorization required).
                                  Without it: legacy server-side sweep (disabled unless
                                  ALLOW_SERVER_SIDE_NETWORK_SCAN, for self-hosted installs).
  GET  /network/scans, /network/scans/{id}

Monitoring through collectors (Phase 4.6):
  GET  /network/overview
  GET  /network/collectors, PATCH /network/collectors/{device_id}      (manage)
  GET/POST /network/monitors, GET/PATCH/DELETE /network/monitors/{id}  (write: manage)
  GET  /network/monitors/{id}/history, /network/monitors/{id}/interfaces
  PATCH /network/interfaces/{id} (manage), GET /network/interfaces/{id}/samples

Firewall syslog and NetFlow/IPFIX (Phase 4.6b):
  GET/POST /network/sources, PATCH/DELETE /network/sources/{id}      (write: manage)
  GET  /network/traffic, /network/flows
"""

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.permissions import NETWORK_MANAGE, NETWORK_READ, NETWORK_SCAN
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.endpoint import Device
from app.models.network import NetworkScan
from app.schemas.network import (
    CollectorResponse,
    CollectorUpdate,
    InterfaceResponse,
    InterfaceSamples,
    InterfaceUpdate,
    MonitorCreate,
    MonitorHistory,
    MonitorResponse,
    MonitorUpdate,
    NetworkOverview,
    NetworkScanListItem,
    NetworkScanRequest,
    NetworkScanResponse,
    FlowRecordResponse,
    SourceCreate,
    SourceResponse,
    SourceUpdate,
    TrafficSummary,
)
from app.services import network_monitor_service as svc
from app.services import network_telemetry_service as telemetry
from app.services.endpoint_service import device_status
from app.services.network_service import run_network_scan

router = APIRouter(prefix="/network", tags=["Network Monitoring"])


# ---------------------------------------------------------------- discovery

@router.post("/scan", response_model=NetworkScanResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("network_scan", 20, 3600))])
def create_scan(
    payload: NetworkScanRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(NETWORK_SCAN)),
):
    if payload.collector_id is not None:
        return svc.create_discovery(db, ctx, payload.target_range, payload.collector_id, payload.confirm_authorized)
    return run_network_scan(db, ctx.user_id, payload.target_range, organization_id=ctx.org_id)


@router.get("/scans", response_model=list[NetworkScanListItem])
def list_scans(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(NETWORK_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        db.query(NetworkScan)
        .filter(NetworkScan.organization_id == ctx.org_id)
        .order_by(NetworkScan.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/scans/{scan_id}", response_model=NetworkScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return get_owned_or_404(db, NetworkScan, scan_id, ctx, "Scan")


# ---------------------------------------------------------------- overview & collectors

@router.get("/overview", response_model=NetworkOverview)
def overview(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return svc.overview(db, ctx)


def _collector_out(device, counts: dict, source_counts: dict | None = None) -> dict:
    data = CollectorResponse.model_validate(device).model_dump()
    data["status"] = device_status(device)
    data["monitors"] = counts.get(str(device.id), 0)
    data["sources"] = (source_counts or {}).get(str(device.id), 0)
    return data


@router.get("/collectors", response_model=list[CollectorResponse])
def list_collectors(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    """Enrolled (non-revoked) devices; `collector_enabled` marks the ones running network checks."""
    counts = svc.monitor_counts(db, ctx.org_id)
    sources = telemetry.source_counts(db, ctx.org_id)
    return [_collector_out(d, counts, sources) for d in svc.list_collectors(db, ctx)]


@router.patch("/collectors/{device_id}", response_model=CollectorResponse)
def update_collector(device_id: str, payload: CollectorUpdate, db: Session = Depends(get_db),
                     ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    device = get_owned_or_404(db, Device, device_id, ctx, "Device")
    if payload.syslog_port is not None or payload.flow_port is not None:
        telemetry.set_ports(db, ctx, device, payload.syslog_port, payload.flow_port)
        db.commit()
    if payload.collector_enabled is not None:
        device = svc.set_collector(db, ctx, device_id, payload.collector_enabled)
    db.refresh(device)
    return _collector_out(device, svc.monitor_counts(db, ctx.org_id), telemetry.source_counts(db, ctx.org_id))


# ---------------------------------------------------------------- monitors

def _monitor_out(m, state: str, names: dict) -> dict:
    data = MonitorResponse.model_validate(m).model_dump()
    data["status"] = state
    data["collector_name"] = names.get(m.collector_id)
    return data


@router.get("/monitors", response_model=list[MonitorResponse])
def list_monitors(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(NETWORK_READ)),
    q: str = Query("", max_length=100),
    check_type: str = Query("", max_length=10),
    state: str = Query("", max_length=20),
    collector_id: str = Query("", max_length=40),
):
    names = svc.collector_names(db, ctx.org_id)
    return [_monitor_out(m, st, names)
            for m, st in svc.list_monitors(db, ctx, q=q, check_type=check_type, state=state, collector_id=collector_id)]


@router.post("/monitors", response_model=MonitorResponse, status_code=status.HTTP_201_CREATED)
def create_monitor(payload: MonitorCreate, db: Session = Depends(get_db),
                   ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    m = svc.create_monitor(db, ctx, payload.model_dump())
    return _monitor_out(m, svc.effective_status(m), svc.collector_names(db, ctx.org_id))


@router.get("/monitors/{monitor_id}", response_model=MonitorResponse)
def get_monitor(monitor_id: str, db: Session = Depends(get_db),
                ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    from app.models.network import NetworkMonitor

    m = get_owned_or_404(db, NetworkMonitor, monitor_id, ctx, "Monitor")
    rows = dict((str(x.id), st) for x, st in svc.list_monitors(db, ctx) if x.id == m.id)
    return _monitor_out(m, rows.get(str(m.id), svc.effective_status(m)), svc.collector_names(db, ctx.org_id))


@router.patch("/monitors/{monitor_id}", response_model=MonitorResponse)
def update_monitor(monitor_id: str, payload: MonitorUpdate, db: Session = Depends(get_db),
                   ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    m = svc.update_monitor(db, ctx, monitor_id, payload.model_dump(exclude_unset=True))
    return _monitor_out(m, svc.effective_status(m), svc.collector_names(db, ctx.org_id))


@router.delete("/monitors/{monitor_id}", status_code=204)
def delete_monitor(monitor_id: str, db: Session = Depends(get_db),
                   ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    svc.delete_monitor(db, ctx, monitor_id)
    return Response(status_code=204)


@router.get("/monitors/{monitor_id}/history", response_model=MonitorHistory)
def monitor_history(monitor_id: str, hours: int = Query(24, ge=1, le=svc.HISTORY_MAX_HOURS),
                    db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return svc.history(db, ctx, monitor_id, hours)


@router.get("/monitors/{monitor_id}/interfaces", response_model=list[InterfaceResponse])
def monitor_interfaces(monitor_id: str, db: Session = Depends(get_db),
                       ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return svc.interfaces(db, ctx, monitor_id)


@router.patch("/interfaces/{iface_id}", response_model=InterfaceResponse)
def update_interface(iface_id: str, payload: InterfaceUpdate, db: Session = Depends(get_db),
                     ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    return svc.set_interface_alert(db, ctx, iface_id, payload.alert_on_down)


@router.get("/interfaces/{iface_id}/samples", response_model=InterfaceSamples)
def interface_samples(iface_id: str, hours: int = Query(24, ge=1, le=svc.HISTORY_MAX_HOURS),
                      db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return svc.interface_samples(db, ctx, iface_id, hours)


# ---------------------------------------------------------------- syslog and flow sources (Phase 4.6b)

def _source_out(src, names: dict, devices: dict) -> dict:
    data = SourceResponse.model_validate(src).model_dump()
    data["collector_name"] = names.get(src.collector_id)
    dev = devices.get(src.collector_id)
    if dev is not None:
        data["listen_port"] = dev.collector_syslog_port if src.kind == "syslog" else dev.collector_flow_port
    return data


def _source_context(db: Session, ctx: TenantContext) -> tuple[dict, dict]:
    devices = {d.id: d for d in db.query(Device).filter(Device.organization_id == ctx.org_id)}
    return {k: (d.display_name or d.hostname) for k, d in devices.items()}, devices


@router.get("/sources", response_model=list[SourceResponse])
def list_sources(kind: str = Query("", max_length=10), db: Session = Depends(get_db),
                 ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    names, devices = _source_context(db, ctx)
    return [_source_out(s, names, devices) for s in telemetry.list_sources(db, ctx, kind)]


@router.post("/sources", response_model=SourceResponse, status_code=status.HTTP_201_CREATED)
def create_source(payload: SourceCreate, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    src = telemetry.create_source(db, ctx, payload.model_dump())
    names, devices = _source_context(db, ctx)
    return _source_out(src, names, devices)


@router.patch("/sources/{source_id}", response_model=SourceResponse)
def update_source(source_id: str, payload: SourceUpdate, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    src = telemetry.update_source(db, ctx, source_id, payload.model_dump(exclude_unset=True))
    names, devices = _source_context(db, ctx)
    return _source_out(src, names, devices)


@router.delete("/sources/{source_id}", status_code=204)
def delete_source(source_id: str, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(require_perm(NETWORK_MANAGE))):
    telemetry.delete_source(db, ctx, source_id)
    return Response(status_code=204)


@router.get("/traffic", response_model=TrafficSummary)
def traffic(hours: int = Query(24, ge=1, le=168), source_id: str | None = Query(None, max_length=64),
            db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return telemetry.traffic(db, ctx, hours, source_id)


@router.get("/flows", response_model=list[FlowRecordResponse])
def flows(hours: int = Query(1, ge=1, le=168), source_id: str | None = Query(None, max_length=64),
          ip: str = Query("", max_length=64), port: int | None = Query(None, ge=1, le=65535),
          limit: int = Query(200, ge=1, le=500), db: Session = Depends(get_db),
          ctx: TenantContext = Depends(require_perm(NETWORK_READ))):
    return telemetry.flows(db, ctx, hours, source_id, ip.strip(), port, limit)
