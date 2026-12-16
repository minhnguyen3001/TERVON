"""Delete expired data. `python -m tervon.workers.purge` runs it once."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from tervon.db.models import (
    Analysis,
    AnalysisEvent,
    AnalysisPayload,
    AuthSession,
    Organization,
    RateLimit,
)
from tervon.db.session import get_engine

# Rate windows are one hour; keep one spare so a window in use is never dropped.
RATE_WINDOW_RETENTION = timedelta(hours=2)
# A queued analysis no worker took in this time is dropped with its untrusted payload.
QUEUED_MAX_AGE = timedelta(seconds=3600)
# Transaction-level advisory lock: one purge at a time across API processes and the worker.
PURGE_LOCK_ID = 0x7E2F_0001


def purge_expired(session: Session, now: datetime) -> int:
    """Delete expired demo orgs (the DB cascades to every row they own), expired
    sessions, and rate-limit/PoW-replay windows older than 2 hours; mark analyses queued for
    over an hour `expired` and delete their payloads. Commits. Returns the number of demo
    orgs removed (0 when another purge holds the lock: it does the work)."""
    if not session.scalar(select(func.pg_try_advisory_xact_lock(PURGE_LOCK_ID))):
        session.rollback()
        return 0
    orgs = session.execute(
        delete(Organization)
        .where(Organization.kind == "demo", Organization.expires_at <= now)
        .returning(Organization.id)
    ).all()
    session.execute(delete(AuthSession).where(AuthSession.expires_at <= now))
    session.execute(delete(RateLimit).where(RateLimit.window_start < now - RATE_WINDOW_RETENTION))
    # A row a worker is claiming is locked: this waits, re-checks status and skips it.
    stale = session.scalars(
        update(Analysis)
        .where(Analysis.status == "queued", Analysis.created_at < now - QUEUED_MAX_AGE)
        .values(status="expired", error="queued too long")
        .returning(Analysis.id)
    ).all()
    for analysis_id in stale:
        seq = session.scalar(
            select(func.max(AnalysisEvent.seq)).where(AnalysisEvent.analysis_id == analysis_id)
        )
        session.add(
            AnalysisEvent(
                analysis_id=analysis_id, seq=(seq or 0) + 1, message="expired", progress=0
            )
        )
    if stale:
        session.execute(delete(AnalysisPayload).where(AnalysisPayload.analysis_id.in_(stale)))
    session.commit()
    return len(orgs)


def purge_once(database_url: str | None = None) -> int:
    with Session(get_engine(database_url)) as session:
        return purge_expired(session, datetime.now(UTC))


def main() -> None:
    print(purge_once())


if __name__ == "__main__":
    main()
