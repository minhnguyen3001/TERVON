from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session
from starlette.requests import Request

from tervon.core.config import get_settings


@lru_cache
def get_engine(url: str | None = None) -> Engine:
    """One pooled engine per database URL; default: the environment's Settings."""
    return create_engine(url or get_settings().database_url, pool_pre_ping=True)


def get_session(request: Request) -> Iterator[Session]:
    """One Session per request, on the database of the settings the app was created with.
    FastAPI dependency; workers use Session(get_engine())."""
    with Session(get_engine(request.app.state.settings.database_url)) as session:
        yield session
