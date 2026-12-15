import hashlib
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

from tervon.api.app import create_app
from tervon.core.config import Settings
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
    User,
)
from tervon.db.session import get_session
from tervon.engines import registry

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _restore_registry() -> Iterator[None]:
    """The engine registry is global; tests may clear or extend it, so put it back after."""
    saved = dict(registry._ENGINES)
    yield
    registry._ENGINES.clear()
    registry._ENGINES.update(saved)


AlembicRunner = Callable[[str, str], None]


@pytest.fixture
def db_engine() -> Iterator[Engine]:
    """Engine pinned (via search_path) to a throwaway schema built by the real migration."""
    url = Settings().database_url  # TERVON_DATABASE_URL locally and in CI
    schema = f"test_{uuid4().hex}"
    admin = create_engine(url)
    with admin.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        run_alembic(engine, "upgrade", "head")
        yield engine
    finally:
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def db(db_engine: Engine) -> Iterator[Session]:
    with Session(db_engine) as session:
        yield session


@pytest.fixture
def alembic_run(db_engine: Engine) -> AlembicRunner:
    return lambda cmd, rev: run_alembic(db_engine, cmd, rev)


def run_alembic(engine: Engine, cmd: str, rev: str) -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        getattr(command, cmd)(cfg, rev)


ClientFactory = Callable[..., TestClient]


@pytest.fixture
def make_client(db_engine: Engine) -> ClientFactory:
    """TestClient factory: `make_client(**settings)`; requests use the throwaway schema."""

    def _session() -> Iterator[Session]:
        with Session(db_engine) as session:
            yield session

    def factory(**overrides: Any) -> TestClient:
        app = create_app(Settings(**overrides))
        app.dependency_overrides[get_session] = _session
        return TestClient(app)

    return factory


@pytest.fixture
def client(make_client: ClientFactory) -> TestClient:
    return make_client()


def _seed_org(
    db: Session, kind: str = "standard", expires_at: datetime | None = None
) -> Organization:
    """One org with a row in every org-owned table; sessions live as long as the org."""
    org = Organization(kind=kind, expires_at=expires_at)
    db.add(org)
    db.flush()
    user = User(org_id=org.id, email=f"{org.id}@example.test", role="owner")
    db.add(user)
    db.flush()
    analysis = Analysis(org_id=org.id, input_type="email", filename="a.eml")
    db.add(analysis)
    db.flush()
    session_expiry = expires_at or datetime.now(UTC) + timedelta(days=1)
    db.add_all(
        [
            AuthSession(token_hash=f"t-{org.id}", user_id=user.id, expires_at=session_expiry),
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


@pytest.fixture
def seed_org() -> Callable[..., Organization]:
    """`seed_org(db, kind="standard", expires_at=None)`: an org with a row in every table."""
    return _seed_org


def _solve_pow(token: str, bits: int) -> str:
    """Brute-force a nonce the way the browser Web Worker does."""
    for n in count():
        digest = hashlib.sha256(f"{token}{n}".encode()).digest()
        if int.from_bytes(digest) >> (256 - bits) == 0:
            return str(n)
    raise AssertionError("unreachable")


@pytest.fixture
def solve_pow() -> Callable[[str, int], str]:
    return _solve_pow
