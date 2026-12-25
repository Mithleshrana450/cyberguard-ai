import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.assistant import MessageRole


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class AnswerSource(BaseModel):
    ref: str
    page: str
    id: uuid.UUID | None  # None: a figure, which opens the page only
    title: str


class AnswerPart(BaseModel):
    text: str
    sources: list[AnswerSource]  # empty: general advice, not based on a record


class AssistantState(BaseModel):
    enabled: bool
    configured: bool
    used_today: int
    daily_limit: int


class ChatMessageResponse(BaseModel):
    id: uuid.UUID
    role: MessageRole
    content: str
    parts: list[AnswerPart] | None = None  # answers since Phase 5.3
    created_at: datetime


class ChatReplyResponse(BaseModel):
    user_message: ChatMessageResponse
    assistant_message: ChatMessageResponse
