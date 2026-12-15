"""Overview numbers for the caller's org, counted in SQL from its own rows only."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import func, select

from tervon.api.deps import CurrentPrincipal, DbSession
from tervon.db.models import Analysis, Finding, Indicator
from tervon.db.scoping import scoped
from tervon.limits import SEVERITIES

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_RECENT = 10


class RecentAnalysis(BaseModel):
    id: UUID
    status: str
    input_type: str
    filename: str | None
    created_at: datetime
    findings_count: int


class DashboardSummary(BaseModel):
    analyses_total: int
    findings_by_severity: dict[str, int]
    recent_analyses: list[RecentAnalysis]
    indicators_total: int


@router.get("/summary")
def summary(principal: CurrentPrincipal, db: DbSession) -> DashboardSummary:
    org = principal.org_id
    analyses_total = db.scalar(scoped(select(func.count(Analysis.id)), Analysis, org)) or 0
    indicators_total = db.scalar(scoped(select(func.count(Indicator.id)), Indicator, org)) or 0
    by_severity = db.execute(
        scoped(select(Finding.severity, func.count()), Finding, org).group_by(Finding.severity)
    )
    findings_count = (
        scoped(select(func.count(Finding.id)), Finding, org)
        .where(Finding.analysis_id == Analysis.id)
        .scalar_subquery()
    )
    recent = db.execute(
        scoped(
            select(
                Analysis.id,
                Analysis.status,
                Analysis.input_type,
                Analysis.filename,
                Analysis.created_at,
                findings_count.label("findings_count"),
            ),
            Analysis,
            org,
        )
        .order_by(Analysis.created_at.desc(), Analysis.id.desc())
        .limit(_RECENT)
    )
    return DashboardSummary(
        analyses_total=analyses_total,
        findings_by_severity=dict.fromkeys(SEVERITIES, 0) | {s: n for s, n in by_severity},
        recent_analyses=[RecentAnalysis.model_validate(r._asdict()) for r in recent],
        indicators_total=indicators_total,
    )
