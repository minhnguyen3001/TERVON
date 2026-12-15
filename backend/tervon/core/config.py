from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TERVON_", env_file=".env", extra="ignore")

    # Local-dev default only; real credentials come from the environment.
    database_url: str = "postgresql+psycopg://tervon:change-me@localhost:5432/tervon"
    session_ttl_seconds: int = 86_400
    # True in production (HTTPS): the session cookie gets the Secure flag.
    cookie_secure: bool = False
    demo_ttl_seconds: int = 3600
    max_upload_bytes: int = 10_000_000
    max_archive_files: int = 1000
    max_archive_uncompressed_bytes: int = 50_000_000
    analysis_timeout_seconds: int = 30
    hourly_analysis_limit: int = 20
    isolation_mode: Literal["strict", "none"] = "strict"


@lru_cache
def get_settings() -> Settings:
    return Settings()
