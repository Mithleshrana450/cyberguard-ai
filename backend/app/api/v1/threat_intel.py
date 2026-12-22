"""
Threat intelligence routes.

* /lookup, /history  - multi-provider reputation lookups (intel:query / intel:read)
* /providers         - which providers are configured (never the keys)
* /iocs...           - the organization's indicator store (read: intel:read,
                       change: intel:manage, recheck: intel:query)
"""

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.permissions import INTEL_MANAGE, INTEL_QUERY, INTEL_READ
from app.core.rate_limit import rate_limit
from app.core.redis_client import get_redis
from app.core.tenancy import TenantContext, get_owned_or_404, require_perm
from app.db.session import get_db
from app.models.threat_intel import Ioc, ThreatLookup
from app.schemas.threat_intel import (
    IocCreate,
    IocImport,
    IocImportResult,
    IocList,
    IocResponse,
    IocSummary,
    IocUpdate,
    LookupRequest,
    LookupResponse,
    ProviderStatus,
)
from app.services import ioc_service, plan_service, ti_providers
from app.services.audit_log import record_audit_log
from app.services.csv_export import csv_safe, dicts_to_csv
from app.services.threat_intel_service import run_lookup

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])

EXPORT_FIELDS = ["type", "value", "verdict", "score", "confidence", "source", "tags", "watchlist", "expires_at",
                 "hit_count", "last_hit_at", "last_checked_at", "description"]


@router.post(
    "/lookup",
    response_model=LookupResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("intel_lookup", 30, 300))],
)
def create_lookup(
    payload: LookupRequest,
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
    ctx: TenantContext = Depends(require_perm(INTEL_QUERY)),
):
    return run_lookup(db, redis_client, ctx.user_id, payload.lookup_type, payload.value, organization_id=ctx.org_id)


@router.get("/history", response_model=list[LookupResponse])
def get_lookup_history(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INTEL_READ)),
    limit: int = Query(50, ge=1, le=200),
):
    return (
        db.query(ThreatLookup)
        .filter(ThreatLookup.organization_id == ctx.org_id)
        .order_by(ThreatLookup.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/history/{lookup_id}", response_model=LookupResponse)
def get_lookup(lookup_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_READ))):
    return get_owned_or_404(db, ThreatLookup, lookup_id, ctx, "Lookup")


@router.get("/providers", response_model=list[ProviderStatus])
def providers(ctx: TenantContext = Depends(require_perm(INTEL_READ))):
    return ti_providers.status()


def _out(ioc: Ioc) -> dict:
    data = IocResponse.model_validate(ioc).model_dump()
    data["expired"] = not ioc_service.is_active(ioc)
    return data


@router.get("/iocs", response_model=IocList)
def list_iocs(
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(INTEL_READ)),
    q: str | None = Query(None, max_length=200),
    ioc_type: str | None = Query(None, pattern="^(ip|domain|url|hash)$"),
    verdict: str | None = Query(None, pattern="^(malicious|suspicious|clean|unknown)$"),
    watchlist: bool | None = None,
    state: str | None = Query(None, pattern="^(active|expired)$"),
    tag: str | None = Query(None, max_length=40),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    query = ioc_service.list_query(db, ctx.org_id, q=q, ioc_type=ioc_type, verdict=verdict, watchlist=watchlist,
                                   state=state, tag=tag)
    total = query.count()
    rows = query.order_by(Ioc.updated_at.desc()).offset(offset).limit(limit).all()
    return {"items": [_out(i) for i in rows], "total": total}


@router.get("/iocs/summary", response_model=IocSummary)
def ioc_summary(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_READ))):
    return {**ioc_service.summary(db, ctx.org_id), "limit": plan_service.plan_for(db, ctx.org_id).max_iocs}


@router.get("/iocs/export.csv")
def export_iocs(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_READ))):
    rows = []
    for i in ioc_service.list_query(db, ctx.org_id).order_by(Ioc.created_at).limit(100_000):
        rows.append({k: csv_safe(v) for k, v in {
            "type": i.ioc_type.value, "value": i.value, "verdict": i.verdict.value, "score": i.score,
            "confidence": i.confidence, "source": i.source, "tags": i.tags, "watchlist": i.on_watchlist,
            "expires_at": i.expires_at.isoformat() if i.expires_at else "", "hit_count": i.hit_count,
            "last_hit_at": i.last_hit_at.isoformat() if i.last_hit_at else "",
            "last_checked_at": i.last_checked_at.isoformat() if i.last_checked_at else "",
            "description": i.description,
        }.items()})
    record_audit_log(db, ctx.user_id, "intel.iocs_exported", details=f"{len(rows)} rows", organization_id=ctx.org_id)
    body = dicts_to_csv(rows) or ",".join(EXPORT_FIELDS) + "\n"
    return Response(content=body, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="indicators.csv"', "Cache-Control": "no-store"})


@router.post("/iocs", response_model=IocResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("intel_ioc_write", 300, 600))])
def create_ioc(payload: IocCreate, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_MANAGE))):
    return _out(ioc_service.create(db, ctx, payload.value, payload.ioc_type, payload.verdict, payload.tags,
                                   payload.description, payload.on_watchlist, payload.expires_in_days))


@router.post("/iocs/import", response_model=IocImportResult,
             dependencies=[Depends(rate_limit("intel_ioc_import", 20, 600))])
def import_iocs(payload: IocImport, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_MANAGE))):
    return ioc_service.bulk_import(db, ctx, payload.text, payload.ioc_type, payload.verdict, payload.tags,
                                   payload.description, payload.on_watchlist, payload.expires_in_days)


@router.get("/iocs/{ioc_id}", response_model=IocResponse)
def get_ioc(ioc_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_READ))):
    return _out(get_owned_or_404(db, Ioc, ioc_id, ctx, "Indicator"))


@router.patch("/iocs/{ioc_id}", response_model=IocResponse)
def update_ioc(ioc_id: str, payload: IocUpdate, db: Session = Depends(get_db),
               ctx: TenantContext = Depends(require_perm(INTEL_MANAGE))):
    return _out(ioc_service.update(db, ctx, ioc_id, payload.model_dump(exclude_unset=True)))


@router.delete("/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_ioc(ioc_id: str, db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(INTEL_MANAGE))):
    ioc_service.delete(db, ctx, ioc_id)


@router.post("/iocs/{ioc_id}/recheck", response_model=LookupResponse, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("intel_lookup", 30, 300))])
def recheck_ioc(ioc_id: str, db: Session = Depends(get_db), redis_client=Depends(get_redis),
                ctx: TenantContext = Depends(require_perm(INTEL_QUERY))):
    """Run a fresh multi-provider lookup for a tracked indicator (shares the lookup rate limit)."""
    ioc = get_owned_or_404(db, Ioc, ioc_id, ctx, "Indicator")
    return run_lookup(db, redis_client, ctx.user_id, ioc.ioc_type, ioc.value, organization_id=ctx.org_id)
