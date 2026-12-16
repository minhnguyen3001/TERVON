from functools import lru_cache
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Public placeholder: fine for local dev, refused in production (env or cookie_secure).
DEV_SERVER_SECRET = "dev-only-insecure-server-secret"
# Known placeholders (compared case-insensitively); always refused, except the exact dev default
# outside production.
_PLACEHOLDER_SECRETS = {
    DEV_SERVER_SECRET,
    "replace-me",
    "change-me",
    "changeme",
    "secret",
    "generate-with-openssl-rand-hex-32",
}
_MIN_SECRET_LEN = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TERVON_", env_file=".env", extra="ignore")

    # "production" refuses the built-in dev secret and any weak one, whatever cookie_secure says.
    env: Literal["development", "production"] = "development"
    # False: POST /auth/register answers 404 (a public deployment closes sign-up).
    registration_enabled: bool = True
    # Local-dev default only; real credentials come from the environment.
    database_url: str = "postgresql+psycopg://tervon:change-me@localhost:5432/tervon"
    # Keys the proof-of-work token HMAC and the daily visitor IP hash.
    server_secret: str = DEV_SERVER_SECRET
    session_ttl_seconds: int = 86_400
    # True in production (HTTPS): the session cookie gets the Secure flag.
    cookie_secure: bool = False
    demo_ttl_seconds: int = 3600
    max_upload_bytes: int = Field(default=10_000_000, ge=1)
    max_archive_files: int = Field(default=1000, ge=1)
    max_archive_uncompressed_bytes: int = Field(default=50_000_000, ge=1)
    analysis_timeout_seconds: int = Field(default=30, gt=0)
    hourly_analysis_limit: int = Field(default=20, ge=1)
    auth_attempt_limit_per_hour: int = Field(default=30, ge=1)
    register_limit_per_hour: int = Field(default=5, ge=1)
    demo_session_limit_per_hour: int = Field(default=10, ge=1)
    # Argon2 hashes allowed at once per process (each uses ~64 MiB).
    max_concurrent_hashes: int = Field(default=2, ge=1)
    # How long a request may wait for a hash slot before getting 503.
    hash_wait_seconds: float = Field(default=10.0, gt=0)
    # How often a live analysis event stream checks the database for new events.
    sse_poll_seconds: float = Field(default=0.5, gt=0)
    # Open live event streams allowed per user and per process.
    max_sse_streams_per_principal: int = Field(default=5, ge=1)
    max_sse_streams_total: int = Field(default=100, ge=1)
    # Reverse proxies in front of the API; 0 = trust only the socket peer address.
    trusted_proxy_count: int = Field(default=0, ge=0)
    # Extra browser origins (e.g. "https://app.example.com") allowed to send writes.
    allowed_origins: list[str] = []
    pow_difficulty_bits: int = Field(default=16, ge=8, le=28)
    # "none" turns engine isolation off: local development on macOS only.
    isolation_mode: Literal["strict", "none"] = "strict"
    # Address-space limit for each engine child process (enforced on Linux).
    engine_memory_bytes: int = Field(default=512_000_000, ge=64_000_000)

    @field_validator("server_secret")
    @classmethod
    def _unwrap_secret(cls, value: str) -> str:
        # .env files and compose often leave padding or one layer of quotes around the value.
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        return value

    @model_validator(mode="after")
    def _refuse_dev_secret_in_production(self) -> Self:
        placeholder = self.server_secret.lower() in _PLACEHOLDER_SECRETS
        # A published placeholder is never a key; only the built-in dev default runs in dev.
        if placeholder and self.server_secret != DEV_SERVER_SECRET:
            raise ValueError("set TERVON_SERVER_SECRET to a random value, not the placeholder")
        weak = placeholder or len(self.server_secret) < _MIN_SECRET_LEN
        if (self.cookie_secure or self.env == "production") and weak:
            raise ValueError(
                "set TERVON_SERVER_SECRET to a random value of 32+ characters in production"
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
