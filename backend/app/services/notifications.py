"""
Notifications (Phase 5.1): a list in the app and, if the person wants it, email.

* A notification is saved in the same transaction as the thing it is about.
* People are only told about things their role can work with. This is checked
  when it is created, when the list is read and before an email is sent.
* Repeats of the same unread thing are counted on one row, emails that are
  ready at the same time become one message, and a person gets at most
  MAX_EMAILS_PER_HOUR messages an hour. The rest wait; they are not dropped.
* Emails contain fixed text only: no names, addresses or incident titles.
* Demo data never notifies anyone.
"""

from __future__ import annotations

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import event, func, text
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.config import settings
from app.core.tenancy import TenantContext
from app.models.notification import Notification, NotificationSetting
from app.models.organization import MemberStatus, Organization, OrganizationMember
from app.models.user import User
from app.services import email_service
from app.services.organization_service import members_with

logger = logging.getLogger(__name__)

# kind -> (permission, page it opens, label in the settings)
KINDS: dict[str, tuple[str, str, str]] = {
    "siem_alert": (P.SIEM_TRIAGE, "siem", "SIEM alerts"),
    "incident_assigned": (P.INCIDENTS_MANAGE, "incidents", "Incidents and tasks assigned to me"),
    "incident_overdue": (P.INCIDENTS_MANAGE, "incidents", "Overdue incidents"),
    "approval_needed": (P.INCIDENTS_APPROVE, "incidents", "Requests that wait for my approval"),
    "approval_result": (P.INCIDENTS_MANAGE, "incidents", "Decisions on my requests"),
    "device_offline": (P.ENDPOINTS_MANAGE, "endpoints", "Devices that stop reporting"),
    "scan_failed": (P.SCANS_RUN, "scanner", "Scheduled scans that fail"),
    "channel_problem": (P.ORG_MANAGE, "settings", "Alert channels that stop working"),
}
SEVERITIES = ("info", "low", "medium", "high", "critical")
GROUP_FOR = timedelta(hours=24)
KEEP_READ, KEEP_UNREAD = timedelta(days=30), timedelta(days=90)

EMAIL_DELAY = 20  # seconds; things that happen together arrive in one message
MAX_EMAILS_PER_HOUR = 10
MAX_LINES = 15
RETRY_AFTER = (timedelta(minutes=5), timedelta(minutes=30), timedelta(hours=2), timedelta(hours=6))
LEASE = timedelta(minutes=15)  # a crashed sender's messages are tried again after this


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# creating
# --------------------------------------------------------------------------

def _email_off(db: Session, org_id, user_ids) -> dict:
    rows = db.query(NotificationSetting).filter(NotificationSetting.organization_id == org_id,
                                                NotificationSetting.user_id.in_(user_ids))
    return {r.user_id: set(json.loads(r.email_off)) for r in rows}


def eligible(db: Session, org_id, kind: str, *, only=None, exclude=None, also: str | None = None) -> set:
    """Ids of active members whose role works with this kind (and holds the permission `also`)."""
    query = members_with(db, org_id, KINDS[kind][0])
    if only is not None:
        query = query.filter(User.id.in_(only))
    return {u.id for u, role in query if u.id != exclude and (also is None or also in P.permissions_for(role))}


def notify(db: Session, org_id, user_ids, kind: str, title: str, email_text: str, *, group: str, target_id=None,
           severity: str | None = None, n: int = 1, many: str | None = None) -> None:
    """Add a notification for each person. Does not commit. `many` is the title once it stands for {n} things."""
    user_ids = set(user_ids)
    if not user_ids:
        return
    db.flush()
    if db.get_bind().dialect.name == "postgresql":
        # One at a time per organization and kind until commit, so simultaneous repeats end up on one row.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": f"{org_id}:{kind}"})
    now = _now()
    # A row its reader is changing right now is skipped and a new one is made: this never waits for a reader.
    open_rows = {r.user_id: r for r in db.query(Notification).filter(
        Notification.organization_id == org_id, Notification.user_id.in_(user_ids), Notification.kind == kind,
        Notification.group_key == group, Notification.read_at.is_(None), Notification.created_at > now - GROUP_FOR,
    ).with_for_update(skip_locked=True)}
    off = _email_off(db, org_id, user_ids)
    send = email_service.is_email_configured()
    for user_id in user_ids:
        row = open_rows.get(user_id)
        total = n + (row.count if row else 0)
        shown = (many.format(n=total) if many and total > 1 else title)[:400]
        if row:
            row.title, row.count, row.updated_at = shown, total, now
            row.target_id = target_id if row.target_id == target_id else None
            continue
        wanted = send and kind not in off.get(user_id, ())
        db.add(Notification(organization_id=org_id, user_id=user_id, kind=kind, severity=severity, title=shown,
                            target_id=target_id if n == 1 else None, group_key=group, count=n, created_at=now,
                            updated_at=now, email_text=email_text[:200],
                            email_status="pending" if wanted else "none", email_attempts=0,
                            email_next_at=now if wanted else None))
        if wanted:
            db.info["notification_email"] = True


def settle(db: Session, org_id, kind: str, target_id) -> None:
    """Mark as read for everyone: the matter was dealt with."""
    db.flush()
    _set_read(db, db.query(Notification.id).filter(
        Notification.organization_id == org_id, Notification.kind == kind, Notification.target_id == target_id,
        Notification.read_at.is_(None)).with_for_update(skip_locked=True))


def _set_read(db: Session, ids_query) -> None:
    ids = [i for (i,) in ids_query]
    for start in range(0, len(ids), 500):
        db.query(Notification).filter(Notification.id.in_(ids[start:start + 500])).update(
            {"read_at": _now()}, synchronize_session=False)


def alert_raised(db: Session, alert, rule_name: str, previous_severity: str | None = None) -> None:
    """Call for a new SIEM alert, or one whose severity rose. Everything raised in one transaction is
    looked at together just before it commits."""
    if not alert.is_demo:
        db.info.setdefault("notification_alerts", []).append((alert, rule_name, previous_severity))


def _rank(severity: str | None) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else 0


@event.listens_for(Session, "before_commit")
def _notify_alerts(db: Session) -> None:
    raised = db.info.pop("notification_alerts", None)
    if not raised:
        return
    by_org: dict = defaultdict(list)
    for item in raised:
        by_org[item[0].organization_id].append(item)
    from app.services import alert_channels

    for org_id, items in by_org.items():
        minimum = _rank(db.query(Organization.notify_min_severity).filter(Organization.id == org_id).scalar())
        groups: dict = defaultdict(list)
        for alert, name, previous in items:
            if _rank(alert.severity) >= minimum and (previous is None or _rank(previous) < minimum):
                groups[(alert.rule_id, name, alert.severity)].append(alert)
        if not groups:
            continue
        people = eligible(db, org_id, "siem_alert")
        db.flush()  # gives new alerts their ids
        for (rule_id, name, severity), alerts in groups.items():
            text = f"{severity.capitalize()} SIEM alert: {name}"
            notify(db, org_id, people, "siem_alert", alerts[0].title if len(alerts) == 1 else "", text,
                   group=f"{rule_id}:{severity}", target_id=alerts[0].id, severity=severity, n=len(alerts),
                   many=name + ": {n} alerts")
            alert_channels.post(db, org_id, "siem_alert", text, group=f"{rule_id}:{severity}",
                                target_id=alerts[0].id, severity=severity, n=len(alerts))


@event.listens_for(Session, "after_rollback")
def _forget(db: Session) -> None:
    db.info.pop("notification_alerts", None)
    db.info.pop("notification_email", None)


@event.listens_for(Session, "after_commit")
def _start_sending(db: Session) -> None:
    if db.info.pop("notification_email", False):
        kick()


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------

def _mine(db: Session, ctx: TenantContext):
    return db.query(Notification).filter(
        Notification.organization_id == ctx.org_id, Notification.user_id == ctx.user_id,
        Notification.kind.in_([k for k, spec in KINDS.items() if ctx.has(spec[0])]))


def unread_count(db: Session, ctx: TenantContext) -> int:
    return _mine(db, ctx).filter(Notification.read_at.is_(None)).count()


def page(db: Session, ctx: TenantContext, *, unread: bool, limit: int, offset: int) -> dict:
    query = _mine(db, ctx)
    if unread:
        query = query.filter(Notification.read_at.is_(None))
    rows = query.order_by(Notification.updated_at.desc(), Notification.id).offset(offset).limit(limit + 1).all()
    return {"unread": unread_count(db, ctx), "more": len(rows) > limit, "items": [
        {"id": r.id, "kind": r.kind, "severity": r.severity, "title": r.title, "count": r.count,
         "page": KINDS[r.kind][1], "target_id": r.target_id, "time": r.updated_at, "read": r.read_at is not None,
         "email_status": r.email_status} for r in rows[:limit]]}


def mark_read(db: Session, ctx: TenantContext, ids: list | None) -> int:
    """The caller's own notifications only; None means all of them."""
    query = _mine(db, ctx).filter(Notification.read_at.is_(None))
    if ids is not None:
        query = query.filter(Notification.id.in_(ids))
    # Always locked in the same order, so two clicks at once cannot block each other.
    _set_read(db, query.with_entities(Notification.id).order_by(Notification.id).with_for_update())
    db.commit()
    return unread_count(db, ctx)


def get_settings(db: Session, ctx: TenantContext) -> dict:
    off = _email_off(db, ctx.org_id, [ctx.user_id]).get(ctx.user_id, set())
    return {"email_available": email_service.is_email_configured(), "email_address": ctx.user.email,
            "min_severity": ctx.organization.notify_min_severity, "max_emails_per_hour": MAX_EMAILS_PER_HOUR,
            "kinds": [{"kind": k, "label": label, "email": k not in off}
                      for k, (permission, _, label) in KINDS.items() if ctx.has(permission)]}


def save_settings(db: Session, ctx: TenantContext, email: dict[str, bool]) -> dict:
    row = db.query(NotificationSetting).filter(NotificationSetting.organization_id == ctx.org_id,
                                               NotificationSetting.user_id == ctx.user_id).first()
    if row is None:
        row = NotificationSetting(organization_id=ctx.org_id, user_id=ctx.user_id, email_off="[]")
        db.add(row)
    off = set(json.loads(row.email_off))
    for kind, on in email.items():
        (off.discard if on else off.add)(kind)
    row.email_off = json.dumps(sorted(off))
    db.commit()
    return get_settings(db, ctx)


def purge(db: Session) -> int:
    now = _now()
    n = db.query(Notification).filter(
        ((Notification.read_at.is_not(None)) & (Notification.read_at < now - KEEP_READ))
        | (Notification.updated_at < now - KEEP_UNREAD)).delete(synchronize_session=False)
    db.commit()
    return n


# --------------------------------------------------------------------------
# email
# --------------------------------------------------------------------------

_timer: threading.Timer | None = None
_timer_lock = threading.Lock()


def kick() -> None:
    """Send waiting emails and channel messages shortly, on another thread. Extra calls while one is planned do nothing."""
    global _timer
    if settings.JOBS_INLINE:  # tests call deliver_due themselves
        return
    with _timer_lock:
        if _timer is None:
            _timer = threading.Timer(EMAIL_DELAY, _work)
            _timer.daemon = True
            _timer.start()


def _work() -> None:
    global _timer
    from app.services import alert_channels, job_runner

    with _timer_lock:
        _timer = None
    for deliver in (deliver_due, alert_channels.deliver_due):
        db = job_runner.session_factory()
        try:
            deliver(db)
        except Exception:  # noqa: BLE001 - a thread must not die silently; the rows stay and are tried again
            logger.exception("Sending notifications failed")
        finally:
            db.close()


def _link(org_id, rows: list[Notification]) -> str:
    where = "notifications"
    if len(rows) == 1:
        where = KINDS[rows[0].kind][1] + (f":{rows[0].target_id}" if rows[0].target_id else "")
    return f"{settings.FRONTEND_URL.strip().rstrip('/')}/?open={where}&org={org_id}"


def _still_wanted(db: Session, user: User | None, org_id, rows: list[Notification]) -> list[Notification]:
    role = db.query(OrganizationMember.role).filter(
        OrganizationMember.organization_id == org_id, OrganizationMember.user_id == rows[0].user_id,
        OrganizationMember.status == MemberStatus.ACTIVE).scalar()
    if user is None or not user.is_active or not user.is_verified or role is None:
        return []
    permissions = P.permissions_for(role)
    off = _email_off(db, org_id, [user.id]).get(user.id, set())
    return [r for r in rows if r.read_at is None and r.kind not in off and KINDS[r.kind][0] in permissions]


def _deliver_to(db: Session, org_id, user_id) -> str | None:
    now = _now()
    rows = db.query(Notification).filter(
        Notification.organization_id == org_id, Notification.user_id == user_id,
        Notification.email_status == "pending", Notification.email_next_at <= now,
    ).order_by(Notification.created_at, Notification.id).limit(200).with_for_update(skip_locked=True).all()
    if not rows:
        db.rollback()
        return None
    user = db.get(User, user_id)
    wanted = _still_wanted(db, user, org_id, rows)
    for row in rows:
        if row not in wanted:
            row.email_status = "skipped"
    if not wanted:
        db.commit()
        return "skipped"
    recent = db.query(func.count(func.distinct(Notification.emailed_at)), func.min(Notification.emailed_at)).filter(
        Notification.user_id == user_id, Notification.emailed_at > now - timedelta(hours=1)).one()
    if recent[0] >= MAX_EMAILS_PER_HOUR:
        oldest = recent[1] if recent[1].tzinfo else recent[1].replace(tzinfo=timezone.utc)
        for row in wanted:
            row.email_next_at = oldest + timedelta(hours=1)
        db.commit()
        return "limited"
    for row in wanted:
        row.email_attempts += 1
        row.email_next_at = now + LEASE
    lines = list(Counter(r.email_text for r in wanted).items())
    texts = [line if n == 1 else f"{line} ({n} times)" for line, n in lines[:MAX_LINES]]
    if len(lines) > MAX_LINES:
        texts.append(f"And {len(lines) - MAX_LINES} more.")
    subject = texts[0] if len(texts) == 1 else f"{len(wanted)} new notifications"
    organization = db.query(Organization.name).filter(Organization.id == org_id).scalar()
    address, link = user.email, _link(org_id, wanted)
    db.commit()  # nothing stays locked while the email provider answers

    try:
        email_service.send_notification_email(address, subject, organization, texts, link)
        sent = True
    except Exception as exc:  # noqa: BLE001 - recorded on the rows and tried again
        logger.warning("Notification email failed: %s", exc.detail if isinstance(exc, HTTPException) else
                       type(exc).__name__)
        sent = False
    now = _now()
    for row in wanted:
        if sent:
            row.email_status, row.emailed_at = "sent", now
        elif row.email_attempts > len(RETRY_AFTER):
            row.email_status = "failed"
        else:
            row.email_next_at = now + RETRY_AFTER[row.email_attempts - 1]
    db.commit()
    return "sent" if sent else "failed"


def deliver_due(db: Session) -> dict:
    """Send every waiting email whose time has come: one message per person and organization."""
    if not email_service.is_email_configured():
        return {}
    people = db.query(Notification.organization_id, Notification.user_id).filter(
        Notification.email_status == "pending", Notification.email_next_at <= _now()).distinct().limit(500).all()
    return dict(Counter(r for r in (_deliver_to(db, org_id, user_id) for org_id, user_id in people) if r))
