"""The analysis job queue lives in the analysis table: status `queued` means waiting."""

from datetime import timedelta
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, aliased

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
    """Take the oldest queued analysis of the org with the fewest running ones; mark it running.
    Commits.

    Deliberately not org-scoped: the worker serves every org. SKIP LOCKED lets several workers
    claim at once without ever getting the same job or waiting on each other. Fairness is
    best-effort: concurrent claims read the running counts before either commits."""
    running = aliased(Analysis)
    org_running = (
        select(func.count())
        .where(running.org_id == Analysis.org_id, running.status == "running")
        .scalar_subquery()
    )
    stmt = (
        select(Analysis)
        .where(Analysis.status == "queued")
        .order_by(org_running, Analysis.created_at, Analysis.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    analysis = session.scalars(stmt).first()
    if analysis is None:
        session.rollback()
        return None
    analysis.status = "running"
    # Starts the reaper's clock at the claim, not at enqueue (a long queue wait is not stuck).
    seq = session.scalar(
        select(func.max(AnalysisEvent.seq)).where(AnalysisEvent.analysis_id == analysis.id)
    )
    session.add(
        AnalysisEvent(
            analysis_id=analysis.id,
            seq=(seq or 0) + 1,
            message="claimed",
            progress=analysis.progress,
        )
    )
    session.commit()
    return analysis


def reap_stuck(session: Session, older_than_s: float) -> int:
    """Fail `running` analyses with no activity for `older_than_s` seconds (their worker died)
    and delete their payloads. Commits. Returns how many were reaped.

    There is no started-at column: activity is the newest AnalysisEvent time, falling back to
    Analysis.created_at. A live worker emits an event at least once per engine, and each engine
    is bounded by the analysis timeout. Not org-scoped, like claim_next."""
    last_activity = func.coalesce(
        select(func.max(AnalysisEvent.created_at))
        .where(AnalysisEvent.analysis_id == Analysis.id)
        .scalar_subquery(),
        Analysis.created_at,
    )
    stmt = (
        select(Analysis)
        .where(
            Analysis.status == "running",
            last_activity < func.now() - timedelta(seconds=older_than_s),
        )
        .with_for_update(skip_locked=True)
    )
    stuck = list(session.scalars(stmt))
    for analysis in stuck:
        seq = session.scalar(
            select(func.max(AnalysisEvent.seq)).where(AnalysisEvent.analysis_id == analysis.id)
        )
        session.add(
            AnalysisEvent(
                analysis_id=analysis.id,
                seq=(seq or 0) + 1,
                message="failed",
                progress=analysis.progress,
            )
        )
        analysis.status = "failed"
        analysis.error = "worker stopped before finishing"
        session.execute(delete(AnalysisPayload).where(AnalysisPayload.analysis_id == analysis.id))
    session.commit()
    return len(stuck)
