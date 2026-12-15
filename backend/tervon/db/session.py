from functools import lru_cache

from sqlalchemy import Engine, create_engine

from tervon.core.config import get_settings


@lru_cache
def get_engine(url: str | None = None) -> Engine:
    """One pooled engine per database URL; default: the environment's Settings."""
    return create_engine(url or get_settings().database_url, pool_pre_ping=True)
