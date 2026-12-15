from collections.abc import Callable, Iterator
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
from tervon.db.session import get_session

BACKEND_DIR = Path(__file__).resolve().parents[1]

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
