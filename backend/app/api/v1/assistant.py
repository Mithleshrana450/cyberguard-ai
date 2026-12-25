from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.permissions import AI_USE
from app.core.rate_limit import rate_limit
from app.core.tenancy import TenantContext, require_perm
from app.db.session import get_db
from app.schemas.assistant import AssistantState, ChatMessageResponse, ChatReplyResponse, ChatRequest
from app.services.assistant_service import clear_history, history, send_message, state

router = APIRouter(prefix="/assistant", tags=["AI Security Assistant"])


@router.post(
    "/chat",
    response_model=ChatReplyResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("ai_chat", 10, 60))],
)
def chat(
    payload: ChatRequest,
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(require_perm(AI_USE)),
):
    user_msg, assistant_msg = send_message(db, ctx, payload.message)
    return ChatReplyResponse(user_message=user_msg, assistant_message=assistant_msg)


@router.get("/state", response_model=AssistantState)
def get_state(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(AI_USE))):
    return state(db, ctx)


@router.get("/history", response_model=list[ChatMessageResponse])
def get_history(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(AI_USE))):
    # Latest 200 messages, returned oldest-first for display.
    return history(db, ctx)


@router.delete("/history", status_code=status.HTTP_204_NO_CONTENT)
def delete_history(db: Session = Depends(get_db), ctx: TenantContext = Depends(require_perm(AI_USE))):
    clear_history(db, ctx)
