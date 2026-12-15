from datetime import UTC, datetime
from uuid import UUID

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import delete, func, inspect, select, update
from sqlalchemy.orm import Session

from tervon.db.base import Base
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
from tervon.db.scoping import scoped

ORG_TABLES = [User, AuthSession, ApiKey, Analysis, AnalysisPayload, AnalysisEvent]
ORG_TABLES += [Finding, Indicator, AuditLog]


def _seed_org(db: Session) -> Organization:
    """One org with a row in every org-owned table."""
    org = Organization(kind="standard")
    db.add(org)
    db.flush()
    user = User(org_id=org.id, email=f"{org.id}@example.test", role="owner")
    db.add(user)
    db.flush()
    analysis = Analysis(org_id=org.id, input_type="email", filename="a.eml")
    db.add(analysis)
    db.flush()
    db.add_all(
        [
            AuthSession(token_hash=f"t-{org.id}", user_id=user.id, expires_at=datetime.now(UTC)),
            ApiKey(org_id=org.id, user_id=user.id, prefix="tv_abc", key_hash=f"k-{org.id}"),
            AnalysisPayload(analysis_id=analysis.id, data=b"untrusted"),
            AnalysisEvent(analysis_id=analysis.id, seq=1, message="queued", progress=0),
            Finding(
                org_id=org.id,
                analysis_id=analysis.id,
                category="indicator-inventory",
                severity="INFO",
                evidence="e",
                explanation="x",
                remediation="r",
                engine="indicator_inventory",
                engine_version="0.1.0",
            ),
            Indicator(org_id=org.id, analysis_id=analysis.id, kind="domain", value="a.test"),
            AuditLog(org_id=org.id, user_id=user.id, action="analysis.create", target="x"),
        ]
    )
    db.commit()
    return org


def test_migration_creates_all_tables(db: Session) -> None:
    tables = set(inspect(db.connection()).get_table_names())
    assert tables == set(Base.metadata.tables) | {"alembic_version"}
    # The hand-written migration must match the models exactly.
    diff = compare_metadata(MigrationContext.configure(db.connection()), Base.metadata)
    assert diff == []


def test_migration_downgrade_removes_all_tables(db: Session, alembic_run) -> None:  # type: ignore[no-untyped-def]
    db.close()
    alembic_run("downgrade", "base")
    assert set(inspect(db.connection()).get_table_names()) == {"alembic_version"}


def test_delete_org_cascades_everything(db: Session) -> None:
    doomed, kept = _seed_org(db), _seed_org(db)
    db.delete(db.get(Organization, doomed.id))
    db.commit()
    for model in ORG_TABLES:
        assert db.scalar(select(func.count()).select_from(model)) == 1, model.__name__
    assert db.scalar(select(func.count()).select_from(Organization)) == 1
    assert db.scalar(select(Analysis.org_id)) == kept.id


def test_scoped_hides_other_org_rows(db: Session) -> None:
    mine, theirs = _seed_org(db), _seed_org(db)
    for model in (User, ApiKey, Analysis, Finding, Indicator, AuditLog):
        org_ids: list[UUID] = list(db.scalars(scoped(select(model.org_id), model, mine.id)))
        assert org_ids == [mine.id], model.__name__
    assert theirs.id != mine.id


def test_scoped_raises_on_model_without_org_id() -> None:
    with pytest.raises(TypeError, match="org_id"):
        scoped(select(RateLimit), RateLimit, UUID(int=1))


def test_audit_log_has_no_content_column(db: Session) -> None:
    cols = {c["name"]: c for c in inspect(db.connection()).get_columns("audit_log")}
    assert set(cols) == {"id", "org_id", "user_id", "action", "target", "at"}
    assert cols["target"]["type"].length <= 200
    assert cols["action"]["type"].length <= 64


def test_scoped_update_only_touches_own_org(db: Session) -> None:
    mine, theirs = _seed_org(db), _seed_org(db)
    db.execute(scoped(update(ApiKey).values(prefix="changed"), ApiKey, mine.id))
    db.commit()
    assert db.scalar(select(ApiKey.prefix).where(ApiKey.org_id == mine.id)) == "changed"
    assert db.scalar(select(ApiKey.prefix).where(ApiKey.org_id == theirs.id)) == "tv_abc"


def test_scoped_delete_only_touches_own_org(db: Session) -> None:
    mine, theirs = _seed_org(db), _seed_org(db)
    db.execute(scoped(delete(ApiKey), ApiKey, mine.id))
    db.commit()
    assert list(db.scalars(select(ApiKey.org_id))) == [theirs.id]


def test_scoped_update_delete_raise_on_model_without_org_id() -> None:
    for stmt in (update(RateLimit).values(count=0), delete(RateLimit)):
        with pytest.raises(TypeError, match="org_id"):
            scoped(stmt, RateLimit, UUID(int=1))
