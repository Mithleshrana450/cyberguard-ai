"""
Plan limits and usage (Phase 3.3b).

Usage is counted from real rows every time:
  * scans_this_month - website scans started since the 1st (UTC), failed ones included;
  * assets           - all assets of the organization;
  * seats            - ACTIVE members + pending (unexpired, unrevoked) invitations;
  * teams            - teams of the organization.

A limit breach raises HTTP 402 with a message naming the plan and limit, so
the frontend can show it directly. Nothing is enforced for unlimited (None).
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.plans import PLANS, Plan, get_plan
from app.models.asset import Asset
from app.models.organization import Invitation, MemberStatus, Organization, OrganizationMember, Team
from app.models.scan import Scan

_LABELS = {
    "scans_per_month": ("scans this month", "scans_this_month"),
    "max_assets": ("assets", "assets"),
    "max_seats": ("seats (members + pending invitations)", "seats"),
    "max_teams": ("teams", "teams"),
    "max_schedules": ("scheduled scans", "schedules"),
    "siem_events_per_day": ("SIEM events per day", "siem_events_today"),
    "max_ingest_keys": ("active SIEM ingest keys", "ingest_keys"),
    "max_iocs": ("threat indicators", "iocs"),
    "max_devices": ("enrolled endpoint devices", "devices"),
    "max_monitors": ("network monitors", "monitors"),
    "max_telemetry_sources": ("syslog and flow sources", "sources"),
    "max_open_cases": ("open forensic cases", "open_cases"),
}


def _month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def count_scans_this_month(db: Session, org_id) -> int:
    return (
        db.query(func.count(Scan.id))
        .filter(Scan.organization_id == org_id, Scan.started_at >= _month_start())
        .scalar()
    )


def count_assets(db: Session, org_id) -> int:
    return db.query(func.count(Asset.id)).filter(Asset.organization_id == org_id).scalar()


def count_active_members(db: Session, org_id) -> int:
    return (
        db.query(func.count(OrganizationMember.id))
        .filter(OrganizationMember.organization_id == org_id, OrganizationMember.status == MemberStatus.ACTIVE)
        .scalar()
    )


def count_pending_invitations(db: Session, org_id) -> int:
    return (
        db.query(func.count(Invitation.id))
        .filter(
            Invitation.organization_id == org_id,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            Invitation.expires_at > datetime.now(timezone.utc),
        )
        .scalar()
    )


def count_schedules(db: Session, org_id) -> int:
    from app.models.job import ScanSchedule

    return db.query(func.count(ScanSchedule.id)).filter(ScanSchedule.organization_id == org_id).scalar()


def count_ingest_keys(db: Session, org_id) -> int:
    from app.models.siem import SiemIngestKey

    return db.query(func.count(SiemIngestKey.id)).filter(
        SiemIngestKey.organization_id == org_id, SiemIngestKey.revoked_at.is_(None)
    ).scalar()


def count_devices(db: Session, org_id) -> int:
    from app.models.endpoint import Device

    return db.query(func.count(Device.id)).filter(Device.organization_id == org_id, Device.revoked_at.is_(None)).scalar()


def assert_can_add_device(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_devices", count_devices(db, org_id))


def count_monitors(db: Session, org_id) -> int:
    from app.models.network import NetworkMonitor

    return db.query(func.count(NetworkMonitor.id)).filter(NetworkMonitor.organization_id == org_id).scalar()


def assert_can_add_monitor(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_monitors", count_monitors(db, org_id))


def count_telemetry_sources(db: Session, org_id) -> int:
    from app.models.network import TelemetrySource

    return db.query(func.count(TelemetrySource.id)).filter(TelemetrySource.organization_id == org_id).scalar()


def assert_can_add_telemetry_source(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_telemetry_sources", count_telemetry_sources(db, org_id))


def count_open_cases(db: Session, org_id) -> int:
    from app.models.forensics import CaseStatus, ForensicCase

    return db.query(func.count(ForensicCase.id)).filter(
        ForensicCase.organization_id == org_id, ForensicCase.status != CaseStatus.CLOSED
    ).scalar()


def assert_can_open_case(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_open_cases", count_open_cases(db, org_id))


def count_teams(db: Session, org_id) -> int:
    return db.query(func.count(Team.id)).filter(Team.organization_id == org_id).scalar()


def plan_for(db: Session, org_id) -> Plan:
    org = db.query(Organization).filter(Organization.id == org_id).first()
    return get_plan(org.plan if org else None)


def usage(db: Session, org_id) -> dict:
    plan = plan_for(db, org_id)
    members = count_active_members(db, org_id)
    pending = count_pending_invitations(db, org_id)
    return {
        "plan": {"code": plan.code, "name": plan.name},
        "limits": {
            "scans_per_month": plan.scans_per_month,
            "assets": plan.max_assets,
            "seats": plan.max_seats,
            "teams": plan.max_teams,
            "schedules": plan.max_schedules,
            "siem_events_per_day": plan.siem_events_per_day,
            "siem_retention_days": plan.siem_retention_days,
            "ingest_keys": plan.max_ingest_keys,
            "iocs": plan.max_iocs,
            "devices": plan.max_devices,
            "monitors": plan.max_monitors,
            "network_retention_days": plan.network_retention_days,
            "telemetry_sources": plan.max_telemetry_sources,
            "open_cases": plan.max_open_cases,
        },
        "usage": {
            "scans_this_month": count_scans_this_month(db, org_id),
            "assets": count_assets(db, org_id),
            "seats": members + pending,
            "active_members": members,
            "pending_invitations": pending,
            "teams": count_teams(db, org_id),
            "schedules": count_schedules(db, org_id),
            "siem_events_today": _siem_events_today(db, org_id),
            "ingest_keys": count_ingest_keys(db, org_id),
            "iocs": _count_iocs(db, org_id),
            "devices": count_devices(db, org_id),
            "monitors": count_monitors(db, org_id),
            "telemetry_sources": count_telemetry_sources(db, org_id),
            "open_cases": count_open_cases(db, org_id),
        },
        "period_start": _month_start(),
    }


def _deny(plan: Plan, limit_field: str, limit: int) -> HTTPException:
    label = _LABELS[limit_field][0]
    return HTTPException(
        status.HTTP_402_PAYMENT_REQUIRED,
        f"Plan limit reached: the {plan.name} plan allows {limit} {label}. "
        "Free up capacity or ask your platform administrator to change the plan.",
    )


def assert_within(db: Session, org_id, limit_field: str, current: int, adding: int = 1) -> None:
    plan = plan_for(db, org_id)
    limit = getattr(plan, limit_field)
    if limit is not None and current + adding > limit:
        raise _deny(plan, limit_field, limit)


def assert_can_scan(db: Session, org_id) -> None:
    assert_within(db, org_id, "scans_per_month", count_scans_this_month(db, org_id))


def assert_can_add_schedule(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_schedules", count_schedules(db, org_id))


def _siem_events_today(db: Session, org_id) -> int:
    from app.services.siem_pipeline import events_today

    return events_today(db, org_id)


def _count_iocs(db: Session, org_id) -> int:
    from app.services.ioc_service import count

    return count(db, org_id)


def assert_can_add_ingest_key(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_ingest_keys", count_ingest_keys(db, org_id))


def assert_siem_capacity(db: Session, org_id, today: int, adding: int) -> None:
    """Daily ingest cap. 429 rather than 402: shippers should back off and retry tomorrow."""
    plan = plan_for(db, org_id)
    limit = plan.siem_events_per_day
    if limit is not None and today + adding > limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Daily SIEM ingest limit reached: the {plan.name} plan allows {limit} events per day (UTC).",
            headers={"Retry-After": "3600"},
        )


def assert_can_add_assets(db: Session, org_id, adding: int = 1) -> None:
    assert_within(db, org_id, "max_assets", count_assets(db, org_id), adding)


def assert_can_invite(db: Session, org_id) -> None:
    assert_within(
        db, org_id, "max_seats", count_active_members(db, org_id) + count_pending_invitations(db, org_id)
    )


def assert_can_activate_member(db: Session, org_id) -> None:
    """For accepting an invitation or reactivating a suspended member (the pending invite is consumed)."""
    assert_within(db, org_id, "max_seats", count_active_members(db, org_id))


def assert_can_add_team(db: Session, org_id) -> None:
    assert_within(db, org_id, "max_teams", count_teams(db, org_id))


def valid_plan_codes() -> list[str]:
    return list(PLANS)
