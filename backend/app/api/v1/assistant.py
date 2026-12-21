from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.core.rate_limit import rate_limit
from app.db.session import get_db
from app.models.assistant import ChatMessage
from app.models.user import User
from app.schemas.assistant import ChatReplyResponse, ChatRequest, ChatMessageResponse
from app.services.assistant_service import clear_history, send_message

router = APIRouter(prefix="/assistant", tags=["AI Security Assistant"])


@router.post(
    "/chat",
    response_model=ChatReplyResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("ai_chat", 30, 300))],
)
def chat(
    payload: ChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    user_msg, assistant_msg = send_message(db, current_user.id, payload.message)
    return ChatReplyResponse(user_message=user_msg, assistant_message=assistant_msg)


@router.get("/history", response_model=list[ChatMessageResponse])
def get_history(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    # Latest 200 messages, returned oldest-first for display.
    recent = (
        db.query(ChatMessage)
        .filter(ChatMessage.user_id == current_user.id)
        .order_by(ChatMessage.created_at.desc())
        .limit(200)
        .all()
    )
    return list(reversed(recent))


@router.delete("/history", status_code=status.HTTP_204_NO_CONTENT)
def delete_history(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    clear_history(db, current_user.id)
