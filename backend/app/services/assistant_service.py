"""One question to the assistant, from choosing records to storing the checked answer (Phase 5.3). Read-only."""

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.tenancy import TenantContext
from app.models.assistant import ChatMessage, MessageRole
from app.services import ai_usage
from app.services.ai_privacy import Hider
from app.services.assistant_ai import ask
from app.services.assistant_records import PAGES, collect
from app.services.audit_log import record_audit_log

MAX_HISTORY_MESSAGES = 4  # sent along for follow-up questions; more stays stored
MAX_HISTORY_CHARS = 600
HIDDEN = "This answer used records that your role can no longer open."


def _history_query(db: Session, ctx):
    # Conversations are private to one user inside one organization.
    return db.query(ChatMessage).filter(ChatMessage.user_id == ctx.user_id, ChatMessage.organization_id == ctx.org_id)


def _view(ctx: TenantContext, message: ChatMessage) -> dict:
    """A stored message as this person may see it today: a role can have lost access since."""
    parts = json.loads(message.parts) if message.parts else None
    content = message.content
    if parts and not all(ctx.has(PAGES[s["page"]]) for p in parts for s in p["sources"]):
        content, parts = HIDDEN, None
    return {"id": message.id, "role": message.role, "content": content, "parts": parts,
            "created_at": message.created_at}


def _recent(db: Session, ctx, limit: int) -> list[dict]:
    rows = _history_query(db, ctx).order_by(ChatMessage.created_at.desc()).limit(limit).all()
    return [_view(ctx, m) for m in reversed(rows)]


def send_message(db: Session, ctx: TenantContext, question: str) -> tuple[dict, dict]:
    asked_at = datetime.now(timezone.utc)
    earlier = [m for m in _recent(db, ctx, MAX_HISTORY_MESSAGES) if m["content"] != HIDDEN]
    last = next((m for m in reversed(earlier) if m["parts"]), None)
    material = collect(db, ctx, question, [s for p in last["parts"] for s in p["sources"]] if last else [])
    conversation = [{"role": m["role"].value, "content": m["content"][:MAX_HISTORY_CHARS]} for m in earlier]

    org_id, user_id = ctx.org_id, ctx.user_id
    ai_usage.take(db, org_id)
    try:
        answer = ask(material.sources, conversation, question, Hider(material.users, material.devices))
    except Exception:
        ai_usage.give_back(db, org_id)
        raise

    parts = [{"text": p["text"], "sources": [
        {"ref": s.ref, "page": s.page, "id": str(s.id) if s.id else None, "title": s.title[:200]}
        for s in p["sources"]]} for p in answer]
    messages = [
        ChatMessage(user_id=user_id, organization_id=org_id, role=MessageRole.USER, content=question,
                    created_at=asked_at),
        ChatMessage(user_id=user_id, organization_id=org_id, role=MessageRole.ASSISTANT,
                    content="\n\n".join(p["text"] for p in parts), parts=json.dumps(parts),
                    created_at=max(datetime.now(timezone.utc), asked_at + timedelta(microseconds=1))),
    ]
    db.add_all(messages)
    used = {s["ref"] for p in parts for s in p["sources"]}
    # What was used, never what was asked: the conversation is private to this person.
    record_audit_log(db, user_id, "assistant.asked", organization_id=org_id, commit=False,
                     details=f"records given: {len(material.sources)}, used as sources: {len(used)}")
    db.commit()
    return _view(ctx, messages[0]), _view(ctx, messages[1])


def history(db: Session, ctx, limit: int = 200) -> list[dict]:
    return _recent(db, ctx, limit)


def clear_history(db: Session, ctx) -> None:
    _history_query(db, ctx).delete(synchronize_session=False)
    db.commit()


def state(db: Session, ctx: TenantContext) -> dict:
    return {"enabled": ctx.organization.ai_enabled, "configured": ai_usage.configured(),
            "used_today": ai_usage.used_today(db, ctx.org_id), "daily_limit": settings.AI_DAILY_LIMIT}
