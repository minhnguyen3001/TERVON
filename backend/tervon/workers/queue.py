"""The analysis job queue lives in the analysis table: status `queued` means waiting."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from tervon.db.models import Analysis, AnalysisEvent, AnalysisPayload
from tervon.intake.types import InputType

_FILENAME_LEN = 255  # Analysis.filename column size


def enqueue(
    session: Session, org_id: UUID, input_type: InputType, filename: str | None, data: bytes
) -> Analysis:
    """Store a queued analysis, its payload and a "queued" event. Commits."""
    analysis = Analysis(
        org_id=org_id,
        input_type=str(input_type),
        filename=None if filename is None else filename[:_FILENAME_LEN],
        status="queued",
        progress=0,
    )
    session.add(analysis)
    session.flush()
    session.add(AnalysisPayload(analysis_id=analysis.id, data=data))
    session.add(AnalysisEvent(analysis_id=analysis.id, seq=1, message="queued", progress=0))
    session.commit()
    return analysis


def claim_next(session: Session) -> Analysis | None:
    """Take the oldest queued analysis and mark it running. Commits.

    Deliberately not org-scoped: the worker serves every org. SKIP LOCKED lets several workers
    claim at once without ever getting the same job or waiting on each other."""
    stmt = (
        select(Analysis)
        .where(Analysis.status == "queued")
        .order_by(Analysis.created_at, Analysis.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    analysis = session.scalars(stmt).first()
    if analysis is None:
        session.rollback()
        return None
    analysis.status = "running"
    session.commit()
    return analysis
