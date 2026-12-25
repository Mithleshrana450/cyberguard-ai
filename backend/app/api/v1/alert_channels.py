"""Slack, Microsoft Teams and webhook channels of the current organization (Phase 5.2). Owners and admins only."""

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.schemas.alert_channel import (ChannelCreate, ChannelCreated, ChannelList, ChannelOut, ChannelUpdate,
                                       SecretOut, TestResult)
from app.services import alert_channels as svc

router = APIRouter(prefix="/alert-channels", tags=["Alert channels"])
_manage = require_perm(P.ORG_MANAGE)
# Saving looks up a host name the caller chose, and a test connects to it.
_limited = [Depends(rate_limit("alert_channel_change", 30, 600))]


@router.get("", response_model=ChannelList)
def list_channels(db: Session = Depends(get_db), ctx: TenantContext = Depends(_manage)):
    return svc.listing(db, ctx)


@router.post("", response_model=ChannelCreated, status_code=status.HTTP_201_CREATED, dependencies=_limited)
def create_channel(payload: ChannelCreate, db: Session = Depends(get_db), ctx: TenantContext = Depends(_manage)):
    return svc.create(db, ctx, payload)


@router.patch("/{channel_id}", response_model=ChannelOut, dependencies=_limited)
def update_channel(channel_id: uuid.UUID, payload: ChannelUpdate, db: Session = Depends(get_db),
                   ctx: TenantContext = Depends(_manage)):
    return svc.update(db, ctx, channel_id, payload)


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_channel(channel_id: uuid.UUID, db: Session = Depends(get_db), ctx: TenantContext = Depends(_manage)):
    svc.delete(db, ctx, channel_id)


@router.post("/{channel_id}/secret", response_model=SecretOut, dependencies=_limited)
def new_secret(channel_id: uuid.UUID, db: Session = Depends(get_db), ctx: TenantContext = Depends(_manage)):
    return {"secret": svc.new_secret(db, ctx, channel_id)}


@router.post("/{channel_id}/test", response_model=TestResult,
             dependencies=[Depends(rate_limit("alert_channel_test", 10, 600))])
def test_channel(channel_id: uuid.UUID, db: Session = Depends(get_db), ctx: TenantContext = Depends(_manage)):
    return svc.send_test(db, ctx, channel_id)
