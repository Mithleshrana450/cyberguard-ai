"""Whether an organization may use AI, and how often per day (Phase 5.3). Covers the assistant and phishing texts."""

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.assistant import AiUsage
from app.models.organization import Organization


def _today():
    return datetime.now(timezone.utc).date()


def configured() -> bool:
    return bool((settings.AI_API_KEY or settings.OPENAI_API_KEY or "").strip())


def used_today(db: Session, org_id) -> int:
    row = db.get(AiUsage, (org_id, _today()), populate_existing=True)
    return row.count if row else 0


def take(db: Session, org_id) -> None:
    """Counts one request before it is sent. Commits, so nothing stays locked while the provider answers."""
    # One at a time per organization: simultaneous questions cannot pass the limit together.
    org = db.query(Organization).filter(Organization.id == org_id).with_for_update(key_share=True)\
        .populate_existing().one()
    if not org.ai_enabled:
        db.rollback()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "An owner of your organization has turned AI off.")
    today = _today()
    row = db.get(AiUsage, (org_id, today), populate_existing=True)
    if row and row.count >= settings.AI_DAILY_LIMIT:
        db.rollback()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Your organization has used its {settings.AI_DAILY_LIMIT} AI requests for today. "
                            "The count starts again at midnight UTC.")
    if row:
        row.count += 1
    else:
        db.query(AiUsage).filter(AiUsage.organization_id == org_id, AiUsage.day < today).delete(
            synchronize_session=False)
        db.add(AiUsage(organization_id=org_id, day=today, count=1))
    db.commit()


def give_back(db: Session, org_id) -> None:
    """The provider did not answer, so the request does not count."""
    db.query(AiUsage).filter(AiUsage.organization_id == org_id, AiUsage.day == _today(), AiUsage.count > 0).update(
        {AiUsage.count: AiUsage.count - 1}, synchronize_session=False)
    db.commit()
