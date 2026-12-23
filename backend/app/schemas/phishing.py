import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models.phishing import AnalysisType, RiskLevel


class UrlAnalysisRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    follow_links: bool = Field(False, description="Request the link to follow its redirects. Its owner can see this.")


class EmailAnalysisRequest(BaseModel):
    raw_email: str = Field(
        min_length=1,
        max_length=1_000_000,
        description="Raw email source, including headers (From, Reply-To, Subject) and body.",
    )
    follow_links: bool = False


class PhishingAnalysisResponse(BaseModel):
    id: uuid.UUID
    analysis_type: AnalysisType
    input_preview: str
    risk_score: int
    risk_level: RiskLevel
    findings_json: str
    ai_explanation: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class PhishingAnalysisDetail(PhishingAnalysisResponse):
    details: dict | None = None
