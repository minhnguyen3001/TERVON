"""Delete expired data. `python -m tervon.workers.purge` runs it once."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from tervon.db.models import AuthSession, Organization, RateLimit
from tervon.db.session import get_engine

# Rate windows are one hour; keep one spare so a window in use is never dropped.
RATE_WINDOW_RETENTION = timedelta(hours=2)


def purge_expired(session: Session, now: datetime) -> int:
    """Delete expired demo orgs (the DB cascades to every row they own), expired
    sessions, and rate-limit/PoW-replay windows older than 2 hours. Commits.
    Returns the number of demo orgs removed."""
    orgs = session.execute(
        delete(Organization)
        .where(Organization.kind == "demo", Organization.expires_at <= now)
        .returning(Organization.id)
    ).all()
    session.execute(delete(AuthSession).where(AuthSession.expires_at <= now))
    session.execute(delete(RateLimit).where(RateLimit.window_start < now - RATE_WINDOW_RETENTION))
    session.commit()
    return len(orgs)


def main() -> None:
    with Session(get_engine()) as session:
        print(purge_expired(session, datetime.now(UTC)))


if __name__ == "__main__":
    main()
