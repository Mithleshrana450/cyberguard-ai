"""
Alerts to Slack, Microsoft Teams and webhooks (Phase 5.2).

* Channels belong to the organization; owners and admins manage them.
* Messages contain fixed text only, like the emails: no names, addresses or incident titles.
* A message is saved in the same transaction as the thing it is about and sent shortly after.
* Slack and Teams addresses must be on the hosts of those services. A webhook may be any public https
  address; private addresses are refused when it is saved and again at every connection.
* Webhooks are signed as described at standardwebhooks.com. Redirects are never followed.
* Failed messages are tried again for about nine hours. If they still fail, or the other side says the
  address is gone, the owners and admins are told.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core import net_safety
from app.core.config import settings
from app.core.secret_box import secret_box
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.alert_channel import AlertChannel, AlertDelivery
from app.models.organization import Organization
from app.services import notifications
from app.services.audit_log import record_audit_log

logger = logging.getLogger(__name__)

# What a whole team can act on. Things meant for one person (assignments, decisions) stay out.
KINDS = {
    "siem_alert": "SIEM alerts",
    "incident_overdue": "Overdue incidents",
    "approval_needed": "Requests that wait for approval",
    "device_offline": "Devices that stop reporting",
    "scan_failed": "Scheduled scans that fail",
}
LABELS = {"slack": "Slack", "teams": "Microsoft Teams", "webhook": "Webhook"}
SLACK_HOSTS = {"hooks.slack.com", "hooks.slack-gov.com"}
# Hosts Microsoft lists for flows started by a request, public and government clouds.
TEAMS_HOSTS = (".api.powerplatform.com", ".logic.azure.com", ".api.gov.powerplatform.microsoft.us",
               ".api.high.powerplatform.microsoft.us", ".api.appsplatform.us", ".logic.azure.us")
# Slack's answers that mean this address will not work again.
SLACK_GONE = {
    "no_service": "Slack says this link was removed or turned off.",
    "no_service_id": "Slack does not know this link.",
    "no_active_hooks": "Slack says this link was removed or turned off.",
    "invalid_token": "Slack says this link is not valid.",
    "no_team": "Slack does not know this workspace.",
    "team_disabled": "The Slack workspace is no longer active.",
    "channel_not_found": "The Slack channel no longer exists.",
    "channel_is_archived": "The Slack channel is archived.",
}

MAX_CHANNELS = 10
MAX_PER_HOUR = {"slack": 20, "teams": 20, "webhook": 120}
MAX_LINES = 15
TIMEOUT, TOTAL_TIME = 5, 10  # seconds per step, and for one whole request
ROUND = 20  # seconds one channel may take before the next one's turn
KEEP = timedelta(days=30)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _box():
    return secret_box("cyberguard alert channel")


# --------------------------------------------------------------------------
# managing
# --------------------------------------------------------------------------

def _bad(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


def _checked_host(kind: str, url: str) -> str:
    """The host of an acceptable address. Raises 422 with a hint otherwise."""
    if re.search(r"[\s\x00-\x1f\\]", url):
        raise _bad("The link contains characters that are not allowed.")
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        raise _bad("This is not a valid link.") from None
    if parsed.scheme.lower() != "https":
        raise _bad("The link must start with https://")
    if kind == "slack" and not (host in SLACK_HOSTS and parsed.path.startswith("/services/")):
        raise _bad("This is not a Slack webhook link. It starts with https://hooks.slack.com/services/")
    if kind == "teams":
        if host.endswith(".webhook.office.com") or host == "outlook.office.com":
            raise _bad("Microsoft retired this kind of link in May 2026. Create a new one with Workflows in Teams.")
        if not host.endswith(TEAMS_HOSTS):
            raise _bad("This is not a Teams Workflows link. Copy the link that Workflows shows after saving.")
    try:
        net_safety.validate_outbound_url(url)
    except net_safety.UnsafeDestinationError as exc:
        raise _bad(str(exc)) from None
    return host[:255]


def _public(db: Session, channel: AlertChannel) -> dict:
    recent = db.query(AlertDelivery).filter(AlertDelivery.channel_id == channel.id).order_by(
        AlertDelivery.created_at.desc(), AlertDelivery.id).limit(5)
    return {"id": channel.id, "type": channel.type, "name": channel.name, "host": channel.host,
            "kinds": json.loads(channel.kinds), "enabled": channel.enabled, "last_sent_at": channel.last_sent_at,
            "last_error": channel.last_error,
            "recent": [{"time": d.sent_at or d.created_at, "text": d.text, "count": d.count, "status": d.status}
                       for d in recent]}


def listing(db: Session, ctx: TenantContext) -> dict:
    rows = db.query(AlertChannel).filter(AlertChannel.organization_id == ctx.org_id).order_by(
        AlertChannel.created_at, AlertChannel.id).all()
    return {"items": [_public(db, c) for c in rows], "max_channels": MAX_CHANNELS,
            "kinds": [{"kind": k, "label": label} for k, label in KINDS.items()]}


def _new_secret() -> str:
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()


def _audit(db: Session, ctx: TenantContext, action: str, channel: AlertChannel, more: str = "") -> None:
    record_audit_log(db, ctx.user_id, action, organization_id=ctx.org_id, commit=False,
                     details=f"{LABELS[channel.type]} channel \"{channel.name}\" ({channel.host}){more}")


def create(db: Session, ctx: TenantContext, payload) -> dict:
    host = _checked_host(payload.type, payload.url)
    # One at a time per organization, so the limit holds.
    db.query(Organization.id).filter(Organization.id == ctx.org_id).with_for_update().one()
    if db.query(AlertChannel.id).filter(AlertChannel.organization_id == ctx.org_id).count() >= MAX_CHANNELS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"An organization can have at most {MAX_CHANNELS} channels.")
    secret = _new_secret() if payload.type == "webhook" else None
    channel = AlertChannel(
        organization_id=ctx.org_id, type=payload.type, name=payload.name, host=host, kinds=json.dumps(payload.kinds),
        url_encrypted=_box().encrypt(payload.url.encode()).decode(),
        secret_encrypted=_box().encrypt(secret.encode()).decode() if secret else None)
    db.add(channel)
    _audit(db, ctx, "alert_channel_created", channel)
    db.commit()
    return {**_public(db, channel), "secret": secret}


def update(db: Session, ctx: TenantContext, channel_id, payload) -> dict:
    channel = get_owned_or_404(db, AlertChannel, channel_id, ctx, "Channel")
    changed = []
    if payload.url is not None:
        channel.host = _checked_host(channel.type, payload.url)
        channel.url_encrypted = _box().encrypt(payload.url.encode()).decode()
        channel.last_error = None
        changed.append("link")
    if payload.name is not None and payload.name != channel.name:
        channel.name = payload.name
        changed.append("name")
    if payload.kinds is not None and payload.kinds != json.loads(channel.kinds):
        channel.kinds = json.dumps(payload.kinds)
        changed.append("alerts")
    if payload.enabled is not None and payload.enabled != channel.enabled:
        channel.enabled = payload.enabled
        if payload.enabled:
            channel.last_error = None
        else:
            _skip_waiting(db, channel.id)
        changed.append("turned on" if payload.enabled else "turned off")
    if changed:
        _audit(db, ctx, "alert_channel_changed", channel, ": " + ", ".join(changed))
    db.commit()
    return _public(db, channel)


def delete(db: Session, ctx: TenantContext, channel_id) -> None:
    channel = get_owned_or_404(db, AlertChannel, channel_id, ctx, "Channel")
    _audit(db, ctx, "alert_channel_deleted", channel)
    db.query(AlertDelivery).filter(AlertDelivery.channel_id == channel.id).delete(synchronize_session=False)
    db.delete(channel)
    db.commit()


def new_secret(db: Session, ctx: TenantContext, channel_id) -> str:
    channel = get_owned_or_404(db, AlertChannel, channel_id, ctx, "Channel")
    if channel.type != "webhook":
        raise _bad("Only webhooks have a signing secret.")
    secret = _new_secret()
    channel.secret_encrypted = _box().encrypt(secret.encode()).decode()
    _audit(db, ctx, "alert_channel_changed", channel, ": new signing secret")
    db.commit()
    return secret


def send_test(db: Session, ctx: TenantContext, channel_id) -> dict:
    channel = get_owned_or_404(db, AlertChannel, channel_id, ctx, "Channel")
    message_id, now = uuid.uuid4(), _now()
    text, link = "This is a test. The channel works.", _link(ctx.org_id, "notifications")
    body = _body(channel.type, ctx.organization.name, [text], link,
                 {"type": "cyberguard.test", "timestamp": now.isoformat(),
                  "data": {"organization_id": str(ctx.org_id), "text": text, "url": link}})
    kind, url, secret = channel.type, channel.url_encrypted, channel.secret_encrypted
    _audit(db, ctx, "alert_channel_tested", channel)
    db.commit()  # nothing stays locked while the other side answers
    error, _ = _send(kind, url, secret, message_id, body)
    db.query(AlertChannel).filter(AlertChannel.id == channel_id).update(
        {"last_error": error} if error else {"last_error": None, "last_sent_at": _now()}, synchronize_session=False)
    db.commit()
    return {"sent": error is None, "detail": error or f"{LABELS[kind]} accepted the test message."}


# --------------------------------------------------------------------------
# creating messages
# --------------------------------------------------------------------------

def post(db: Session, org_id, kind: str, text: str, *, group: str, target_id=None, severity: str | None = None,
         n: int = 1) -> None:
    """Queue a message for every channel that wants this kind. Does not commit. `text` must be fixed text."""
    channels = [c for c in db.query(AlertChannel).filter(AlertChannel.organization_id == org_id,
                                                         AlertChannel.enabled.is_(True)) if kind in json.loads(c.kinds)]
    if not channels:
        return
    db.flush()
    # Repeats join a message nobody has tried to send yet. One being sent right now is locked and skipped.
    waiting = {d.channel_id: d for d in db.query(AlertDelivery).filter(
        AlertDelivery.channel_id.in_([c.id for c in channels]), AlertDelivery.kind == kind,
        AlertDelivery.group_key == group, AlertDelivery.status == "pending", AlertDelivery.attempts == 0,
    ).with_for_update(skip_locked=True)}
    now = _now()
    for channel in channels:
        row = waiting.get(channel.id)
        if row:
            row.count += n
            row.target_id = target_id if row.target_id == target_id else None
        else:
            db.add(AlertDelivery(organization_id=org_id, channel_id=channel.id, kind=kind, severity=severity,
                                 text=text[:200], target_id=target_id if n == 1 else None, group_key=group[:120],
                                 count=n, created_at=now, next_at=now))
    db.info["notification_email"] = True  # wakes the sender after the commit


# --------------------------------------------------------------------------
# message formats
# --------------------------------------------------------------------------

def _link(org_id, where: str) -> str:
    return f"{settings.FRONTEND_URL.strip().rstrip('/')}/?open={where}&org={org_id}"


def _slack(organization: str, lines: list[str], link: str) -> dict:
    def escaped(value: str) -> str:
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    text = "\n".join([f"CyberGuard AI - {organization}", *lines])[:2900]
    return {
        "text": escaped(text),  # shown in the notification on the phone
        "blocks": [
            # plain_text: nothing in it can become a link or mention everyone
            {"type": "section", "text": {"type": "plain_text", "text": text, "emoji": False}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"<{escaped(link)}|Open in CyberGuard AI>",
                                         "verbatim": True}},
        ],
    }


def _teams(organization: str, lines: list[str], link: str) -> dict:
    def plain(value: str) -> str:
        return re.sub(r"[\[\]*_`#<>\\]", " ", value)  # Teams would read these as formatting or links

    blocks = [{"type": "TextBlock", "text": f"CyberGuard AI - {plain(organization)}", "weight": "Bolder", "wrap": True}]
    blocks += [{"type": "TextBlock", "text": plain(line), "wrap": True, "spacing": "Small"} for line in lines]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.2", "body": blocks,
                    "actions": [{"type": "Action.OpenUrl", "title": "Open in CyberGuard AI", "url": link}]}}]}


def _body(kind: str, organization: str, lines: list[str], link: str, event: dict) -> bytes:
    message = event if kind == "webhook" else (_slack if kind == "slack" else _teams)(organization, lines, link)
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()


def _message(db: Session, channel: AlertChannel, rows: list[AlertDelivery]) -> bytes:
    first = rows[0]
    where = "notifications"
    if len(rows) == 1:
        where = notifications.KINDS[first.kind][1] + (f":{first.target_id}" if first.target_id else "")
    link = _link(channel.organization_id, where)
    if channel.type == "webhook":
        created = first.created_at if first.created_at.tzinfo else first.created_at.replace(tzinfo=timezone.utc)
        # The same for every attempt, so a receiver can recognise a repeat by its id.
        return _body("webhook", "", [], link, {
            "type": f"cyberguard.{first.kind}", "timestamp": created.isoformat(),
            "data": {"organization_id": str(channel.organization_id), "severity": first.severity,
                     "count": first.count, "text": first.text, "url": link}})
    counts: Counter = Counter()
    for row in rows:
        counts[row.text] += row.count
    lines = [text if n == 1 else f"{text} ({n} times)" for text, n in counts.items()]
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES] + [f"And {len(lines) - MAX_LINES} more."]
    organization = db.query(Organization.name).filter(Organization.id == channel.organization_id).scalar()
    return _body(channel.type, organization, lines, link, {})


# --------------------------------------------------------------------------
# sending
# --------------------------------------------------------------------------

def sign(secret: str, message_id: str, timestamp: int, body: bytes) -> str:
    key = base64.b64decode(secret.removeprefix("whsec_"))
    digest = hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode()


def _send(kind: str, url_encrypted: str, secret_encrypted: str | None, message_id, body: bytes) -> tuple[str | None, bool]:
    """(what went wrong or None, whether the address is gone for good). The address is never logged."""
    try:
        url = _box().decrypt(url_encrypted.encode()).decode()
        secret = _box().decrypt(secret_encrypted.encode()).decode() if secret_encrypted else None
    except InvalidToken:
        logger.error("An alert channel cannot be decrypted. Was SECRET_KEY changed?")
        return "The saved link cannot be read any more. Delete this channel and add it again.", True
    headers = {"Content-Type": "application/json", "User-Agent": "CyberGuard-AI"}
    if secret:
        timestamp = int(time.time())
        headers.update({"webhook-id": str(message_id), "webhook-timestamp": str(timestamp),
                        "webhook-signature": sign(secret, str(message_id), timestamp, body)})
    try:
        code, answer = net_safety.post(url, body=body, headers=headers, timeout=TIMEOUT, total=TOTAL_TIME)
    except net_safety.UnsafeDestinationError:
        return "The address could not be found, or it is not a public one.", False
    except requests.exceptions.SSLError:
        return "The secure connection failed. Check the certificate of the address.", False
    except (requests.RequestException, OSError) as exc:
        logger.warning("Alert channel request failed: %s", type(exc).__name__)
        return "The address did not answer in time or refused the connection.", False
    if 200 <= code < 300:
        return None, False
    if kind == "slack" and answer.strip() in SLACK_GONE:
        return SLACK_GONE[answer.strip()], True
    if code == 410:
        return "The other side says this address no longer exists (410).", True
    if 300 <= code < 400:
        return f"The address redirects somewhere else ({code}). Enter the final address.", False
    if code == 429:
        return "The other side says there are too many messages (429).", False
    return f"The other side answered with an error ({code}).", False


def _waiting(db: Session, channel_id):
    return db.query(AlertDelivery).filter(AlertDelivery.channel_id == channel_id, AlertDelivery.status == "pending")


def _skip_waiting(db: Session, channel_id) -> None:
    _waiting(db, channel_id).update({"status": "skipped"}, synchronize_session=False)


def _send_next(db: Session, channel_id) -> str | None:
    now = _now()
    channel = db.query(AlertChannel).filter(AlertChannel.id == channel_id).with_for_update(skip_locked=True).first()
    due = _waiting(db, channel_id).filter(AlertDelivery.next_at <= now)
    rows = due.order_by(AlertDelivery.created_at, AlertDelivery.id).limit(
        1 if channel.type == "webhook" else 200).with_for_update(skip_locked=True).all() if channel else []
    if not rows:
        db.rollback()
        return None
    if not channel.enabled:
        _skip_waiting(db, channel_id)
        db.commit()
        return "skipped"
    sent, oldest = db.query(func.count(func.distinct(AlertDelivery.sent_at)), func.min(AlertDelivery.sent_at)).filter(
        AlertDelivery.channel_id == channel_id, AlertDelivery.sent_at > now - timedelta(hours=1)).one()
    if sent >= MAX_PER_HOUR[channel.type]:
        due.update({"next_at": oldest + timedelta(hours=1)}, synchronize_session=False)
        db.commit()
        return "limited"
    attempts = {}
    for row in rows:
        row.attempts += 1
        row.next_at = now + notifications.LEASE
        attempts[row.id] = row.attempts
    body, kind = _message(db, channel, rows), channel.type
    url, secret = channel.url_encrypted, channel.secret_encrypted
    db.commit()  # nothing stays locked while the other side answers

    error, gone = _send(kind, url, secret, next(iter(attempts)), body)
    return _record(db, channel_id, attempts, error, gone)


def _record(db: Session, channel_id, attempts: dict, error: str | None, gone: bool) -> str:
    """Save the outcome. Someone may have deleted or turned off the channel in the meantime."""
    now = _now()
    channel = db.query(AlertChannel).filter(AlertChannel.id == channel_id).with_for_update().populate_existing().first()
    if channel is None:
        db.rollback()
        return "skipped"
    if error is None:
        db.query(AlertDelivery).filter(AlertDelivery.id.in_(attempts)).update(
            {"status": "sent", "sent_at": now}, synchronize_session=False)
        channel.last_sent_at, channel.last_error = now, None
        db.commit()
        return "sent"
    channel.last_error = error
    given_up = False
    retry = notifications.RETRY_AFTER
    for row_id, n in attempts.items():
        row = _waiting(db, channel_id).filter(AlertDelivery.id == row_id)
        if gone or n > len(retry):
            given_up = True
            row.update({"status": "failed"}, synchronize_session=False)
        else:
            row.update({"next_at": now + retry[n - 1]}, synchronize_session=False)
    if gone:
        channel.enabled = False
        _skip_waiting(db, channel_id)
    else:  # the others would meet the same problem now
        _waiting(db, channel_id).filter(AlertDelivery.next_at <= now).update(
            {"next_at": now + retry[0]}, synchronize_session=False)
    if given_up:
        org_id = channel.organization_id
        what = "was turned off" if gone else "does not accept messages"
        notifications.notify(
            db, org_id, notifications.eligible(db, org_id, "channel_problem"), "channel_problem",
            f"{LABELS[channel.type]} channel \"{channel.name}\" {what}: {error}",
            "An alert channel stopped working", group=str(channel_id), target_id=channel_id)
    db.commit()
    return "failed"


def deliver_due(db: Session) -> dict:
    """Send waiting messages whose time has come. Slack and Teams get one combined message, webhooks one each."""
    def due():
        return db.query(AlertDelivery.channel_id).filter(AlertDelivery.status == "pending",
                                                         AlertDelivery.next_at <= _now()).distinct()

    results: Counter = Counter()
    for (channel_id,) in due().limit(500).all():
        until = time.monotonic() + ROUND
        while time.monotonic() < until:
            outcome = _send_next(db, channel_id)
            if outcome:
                results[outcome] += 1
            if outcome != "sent":
                break
    if due().first():
        notifications.kick()
    db.rollback()
    return dict(results)


def purge(db: Session) -> int:
    n = db.query(AlertDelivery).filter(AlertDelivery.created_at < _now() - KEEP).delete(synchronize_session=False)
    db.commit()
    return n
