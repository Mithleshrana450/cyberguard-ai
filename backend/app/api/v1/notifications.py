"""The caller's own notifications in the current organization (Phase 5.1)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, get_tenant_context
from app.db.session import get_db
from app.schemas.notification import (MarkRead, NotificationPage, NotificationSettingsOut, NotificationSettingsUpdate,
                                      UnreadCount)
from app.services import email_service
from app.services import notifications as svc

router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get("", response_model=NotificationPage)
def list_notifications(unread: bool = False, limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0, le=10_000),
                       db: Session = Depends(get_db), ctx: TenantContext = Depends(get_tenant_context)):
    return svc.page(db, ctx, unread=unread, limit=limit, offset=offset)


@router.get("/unread-count", response_model=UnreadCount)
def unread_count(db: Session = Depends(get_db), ctx: TenantContext = Depends(get_tenant_context)):
    return {"unread": svc.unread_count(db, ctx)}


@router.post("/read", response_model=UnreadCount)
def mark_read(payload: MarkRead, db: Session = Depends(get_db), ctx: TenantContext = Depends(get_tenant_context)):
    return {"unread": svc.mark_read(db, ctx, payload.ids)}


@router.get("/settings", response_model=NotificationSettingsOut)
def read_settings(db: Session = Depends(get_db), ctx: TenantContext = Depends(get_tenant_context)):
    return svc.get_settings(db, ctx)


@router.put("/settings", response_model=NotificationSettingsOut)
def save_settings(payload: NotificationSettingsUpdate, db: Session = Depends(get_db),
                  ctx: TenantContext = Depends(get_tenant_context)):
    return svc.save_settings(db, ctx, payload.email)


@router.post("/test-email", status_code=status.HTTP_204_NO_CONTENT,
             dependencies=[Depends(rate_limit("notification_test_email", 3, 600))])
def test_email(ctx: TenantContext = Depends(get_tenant_context)):
    """Only ever sent to the caller's own address."""
    if not email_service.is_email_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Email is not set up on the server.")
    email_service.send_notification_email(ctx.user.email, "Test email", ctx.organization.name,
                                          ["This is a test. Notification emails work."],
                                          svc.settings.FRONTEND_URL.strip().rstrip("/"))
