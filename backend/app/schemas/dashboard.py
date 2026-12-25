"""The dashboard's figures (Phase 5.4). None means "your role may not see this", never zero."""

import uuid
from typing import Literal

from pydantic import BaseModel

from app.schemas.forensic_cases import Moment

Range = Literal["24h", "7d", "30d", "90d"]


class LowestSite(BaseModel):
    id: uuid.UUID  # the scan
    target_url: str
    score: int


class Score(BaseModel):
    value: int | None  # None: no active asset was scanned yet
    sites: int
    change: int | None
    lowest: LowestSite | None


class Count(BaseModel):
    now: int
    before: int


class Counts(BaseModel):
    alerts: Count | None
    incidents: Count | None
    vulnerabilities: Count | None
    fixed: Count | None
    scans: Count | None


class Step(BaseModel):
    start: Moment
    alerts: int | None
    incidents: int | None
    vulnerabilities: int | None


class Open(BaseModel):
    vulnerabilities: dict[str, int] | None
    alerts: dict[str, int] | None
    incidents: dict[str, int] | None


class AttentionItem(BaseModel):
    id: uuid.UUID
    title: str
    severity: str | None
    time: Moment | None


class AttentionGroup(BaseModel):
    kind: str
    page: str
    count: int
    items: list[AttentionItem]


class DashboardSummary(BaseModel):
    range: Range
    start: Moment
    end: Moment
    step_hours: int
    score: Score | None
    counts: Counts
    trend: list[Step]
    open: Open
    attention: list[AttentionGroup]
