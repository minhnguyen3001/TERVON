from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.orm import Session

import tervon.workers.purge as purge_mod
from tervon.db.models import (
    Analysis,
    AnalysisEvent,
    AnalysisPayload,
    ApiKey,
    AuditLog,
    AuthSession,
    Finding,
    Indicator,
    Organization,
    RateLimit,
    User,
)
from tervon.intake.types import InputType
from tervon.workers.purge import purge_expired
from tervon.workers.queue import enqueue

ORG_TABLES = [User, AuthSession, ApiKey, Analysis, AnalysisPayload, AnalysisEvent]
ORG_TABLES += [Finding, Indicator, AuditLog]
SeedOrg = Callable[..., Organization]


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_purge_removes_expired_org_and_all_rows(db: Session, seed_org: SeedOrg) -> None:
    now = datetime.now(UTC)
    doomed_id = seed_org(db, "demo", now - timedelta(minutes=1)).id
    kept = seed_org(db)
    assert purge_expired(db, now) == 1
    assert db.get(Organization, doomed_id) is None
    for model in ORG_TABLES:
        assert _count(db, model) == 1, model.__name__
    assert db.scalar(select(Analysis.org_id)) == kept.id


def test_purge_keeps_unexpired_org(db: Session, seed_org: SeedOrg) -> None:
    now = datetime.now(UTC)
    org = seed_org(db, "demo", now + timedelta(minutes=30))
    assert purge_expired(db, now) == 0
    assert db.get(Organization, org.id) is not None
    for model in ORG_TABLES:
        assert _count(db, model) == 1, model.__name__


def test_purge_drops_stale_sessions_and_rate_windows(db: Session, seed_org: SeedOrg) -> None:
    now = datetime.now(UTC)
    seed_org(db)  # standard org: its session is still valid
    user_id = db.scalar(select(User.id))
    db.add(AuthSession(token_hash="stale", user_id=user_id, expires_at=now - timedelta(seconds=1)))
    old, recent = now - timedelta(hours=3), now - timedelta(minutes=30)
    db.add_all([RateLimit(key_hash="k", window_start=w, count=1) for w in (old, recent)])
    db.commit()
    assert purge_expired(db, now) == 0
    assert list(db.scalars(select(AuthSession.token_hash))) != ["stale"]
    assert _count(db, AuthSession) == 1
    assert list(db.scalars(select(RateLimit.window_start))) == [recent]


def test_purge_cli_prints_count(
    db_engine: Engine,
    db: Session,
    seed_org: SeedOrg,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_org(db, "demo", datetime.now(UTC) - timedelta(minutes=1))
    monkeypatch.setattr(purge_mod, "get_engine", lambda url=None: db_engine)
    purge_mod.main()
    assert capsys.readouterr().out.strip() == "1"


def test_purge_expires_old_queued_payloads_and_sets_expired(db: Session) -> None:
    org = Organization()
    db.add(org)
    db.commit()
    old = enqueue(db, org.id, InputType.EMAIL, None, b"old").id
    fresh = enqueue(db, org.id, InputType.EMAIL, None, b"fresh").id
    running = enqueue(db, org.id, InputType.EMAIL, None, b"run").id
    hour_ago = datetime.now(UTC) - timedelta(seconds=3601)
    db.execute(update(Analysis).where(Analysis.id != fresh).values(created_at=hour_ago))
    db.execute(update(Analysis).where(Analysis.id == running).values(status="running"))
    db.commit()
    purge_expired(db, datetime.now(UTC))
    db.expire_all()
    expired = db.get(Analysis, old)
    assert expired is not None and expired.status == "expired"
    assert expired.error == "queued too long"
    assert db.get(AnalysisPayload, old) is None
    events = db.scalars(select(AnalysisEvent.message).where(AnalysisEvent.analysis_id == old))
    assert list(events)[-1] == "expired"
    for kept in (fresh, running):  # young queued and running analyses are left alone
        assert db.get(AnalysisPayload, kept) is not None
    assert {db.get(Analysis, i).status for i in (fresh, running)} == {"queued", "running"}  # type: ignore[union-attr]
    assert purge_expired(db, datetime.now(UTC)) == 0  # idempotent


def test_concurrent_purge_returns_zero_without_blocking(
    db_engine: Engine, db: Session, seed_org: SeedOrg
) -> None:
    doomed = seed_org(db, "demo", datetime.now(UTC) - timedelta(minutes=1)).id
    with Session(db_engine) as other:
        # Another purge is mid-transaction: it holds the purge lock.
        assert other.scalar(select(func.pg_try_advisory_xact_lock(purge_mod.PURGE_LOCK_ID)))
        db.execute(text("SET lock_timeout = '2s'"))
        assert purge_expired(db, datetime.now(UTC)) == 0
        assert db.get(Organization, doomed) is not None  # it did nothing
        other.rollback()
    assert purge_expired(db, datetime.now(UTC)) == 1
