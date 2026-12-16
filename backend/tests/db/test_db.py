from collections.abc import Callable
from uuid import UUID

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, delete, func, inspect, select, update
from sqlalchemy.exc import IntegrityError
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

SeedOrg = Callable[..., Organization]

ORG_TABLES = [User, AuthSession, ApiKey, Analysis, AnalysisPayload, AnalysisEvent]
ORG_TABLES += [Finding, Indicator, AuditLog]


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


def test_demo_org_requires_expiry(db: Session) -> None:
    db.add(Organization(kind="demo"))
    with pytest.raises(IntegrityError, match="ck_organization_demo_expires"):
        db.flush()


def test_migration_0002_indexes_and_downgrade(db: Session, alembic_run) -> None:  # type: ignore[no-untyped-def]
    def indexed(table: str) -> set[str]:
        return {i["name"] or "" for i in inspect(db.connection()).get_indexes(table)}

    expected = {
        "organization": "ix_organization_expires_at",
        "auth_session": "ix_auth_session_expires_at",
        "rate_limit": "ix_rate_limit_window_start",
    }
    for table, name in expected.items():
        assert name in indexed(table)
    db.close()
    alembic_run("downgrade", "0001")
    for table, name in expected.items():
        assert name not in indexed(table)
    db.add(Organization(kind="demo"))  # the CHECK constraint is gone again
    db.commit()


def test_migration_0003_adds_finding_columns_and_downgrade(db: Session, alembic_run) -> None:  # type: ignore[no-untyped-def]
    def columns() -> set[str]:
        return {c["name"] for c in inspect(db.connection()).get_columns("finding")}

    assert {"rule_id", "plain"} <= columns()
    db.close()
    alembic_run("downgrade", "0002")
    assert not {"rule_id", "plain"} & columns()


def test_migration_0004_adds_analysis_started_at_and_downgrade(db: Session, alembic_run) -> None:  # type: ignore[no-untyped-def]
    def columns() -> set[str]:
        return {c["name"] for c in inspect(db.connection()).get_columns("analysis")}

    def indexes() -> set[str]:
        return {i["name"] or "" for i in inspect(db.connection()).get_indexes("analysis")}

    assert "started_at" in columns()
    assert "ix_analysis_org_id_started_at" in indexes()
    db.close()
    alembic_run("downgrade", "0003")
    assert "started_at" not in columns()
    assert "ix_analysis_org_id_started_at" not in indexes()


def test_delete_org_cascades_everything(db: Session, seed_org: SeedOrg) -> None:
    doomed, kept = seed_org(db), seed_org(db)
    db.delete(db.get(Organization, doomed.id))
    db.commit()
    for model in ORG_TABLES:
        assert db.scalar(select(func.count()).select_from(model)) == 1, model.__name__
    assert db.scalar(select(func.count()).select_from(Organization)) == 1
    assert db.scalar(select(Analysis.org_id)) == kept.id


def test_scoped_hides_other_org_rows(db: Session, seed_org: SeedOrg) -> None:
    mine, theirs = seed_org(db), seed_org(db)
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


def test_scoped_update_only_touches_own_org(db: Session, seed_org: SeedOrg) -> None:
    mine, theirs = seed_org(db), seed_org(db)
    db.execute(scoped(update(ApiKey).values(prefix="changed"), ApiKey, mine.id))
    db.commit()
    assert db.scalar(select(ApiKey.prefix).where(ApiKey.org_id == mine.id)) == "changed"
    assert db.scalar(select(ApiKey.prefix).where(ApiKey.org_id == theirs.id)) == "tv_abc"


def test_scoped_delete_only_touches_own_org(db: Session, seed_org: SeedOrg) -> None:
    mine, theirs = seed_org(db), seed_org(db)
    db.execute(scoped(delete(ApiKey), ApiKey, mine.id))
    db.commit()
    assert list(db.scalars(select(ApiKey.org_id))) == [theirs.id]


def test_scoped_update_delete_raise_on_model_without_org_id() -> None:
    for stmt in (update(RateLimit).values(count=0), delete(RateLimit)):
        with pytest.raises(TypeError, match="org_id"):
            scoped(stmt, RateLimit, UUID(int=1))


def test_api_session_uses_the_apps_database_url() -> None:
    from types import SimpleNamespace
    from typing import Any

    from tervon.api.deps import get_session
    from tervon.core.config import Settings

    url = "postgresql+psycopg://someone:pw@db.invalid:5432/other"
    request: Any = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(settings=Settings(database_url=url)))
    )
    session = next(get_session(request))  # nothing connects until a query runs
    bind = session.get_bind()
    assert isinstance(bind, Engine)
    assert bind.url.render_as_string(hide_password=False) == url
