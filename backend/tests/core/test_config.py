import os
import secrets
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from tervon.core.config import DEV_SERVER_SECRET, Settings, get_settings


def test_settings_defaults_match_spec(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # Ignore a developer's .env and TERVON_* shell vars so only code defaults are checked.
    for name in [n for n in os.environ if n.startswith("TERVON_")]:
        monkeypatch.delenv(name)
    s = Settings(_env_file=None)
    assert s.demo_ttl_seconds == 3600
    assert s.max_upload_bytes == 10_000_000
    assert s.max_archive_files == 1000
    assert s.max_archive_uncompressed_bytes == 50_000_000
    assert s.analysis_timeout_seconds == 30
    assert s.hourly_analysis_limit == 20
    assert s.isolation_mode == "strict"
    assert s.auth_attempt_limit_per_hour == 30
    assert s.register_limit_per_hour == 5
    assert s.demo_session_limit_per_hour == 10
    assert s.max_concurrent_hashes == 2
    assert s.trusted_proxy_count == 0
    assert s.allowed_origins == []
    assert s.pow_difficulty_bits == 16
    assert s.engine_memory_bytes == 512_000_000


def test_settings_read_tervon_env_prefix(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("TERVON_DATABASE_URL", "postgresql+psycopg://u:p@db/x")
    assert Settings().database_url == "postgresql+psycopg://u:p@db/x"


def test_get_settings_is_cached() -> None:
    assert get_settings() is get_settings()


def test_dev_server_secret_refused_in_production(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("TERVON_SERVER_SECRET", raising=False)
    assert Settings(_env_file=None).server_secret == DEV_SERVER_SECRET
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        Settings(_env_file=None, cookie_secure=True)
    assert Settings(_env_file=None, cookie_secure=True, server_secret="s" * 32).cookie_secure


@pytest.mark.parametrize("bits", [7, 29])
def test_pow_difficulty_out_of_range_refused(bits: int) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, pow_difficulty_bits=bits)


@pytest.mark.parametrize(
    "secret",
    [
        "replace-me",
        "REPLACE-ME",
        "generate-with-openssl-rand-hex-32",
        "change-me",
        DEV_SERVER_SECRET,
        "short-but-random-Xk3",
        "a" * 31,
    ],
)
def test_placeholder_or_short_secret_refused_in_production(secret: str) -> None:
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        Settings(_env_file=None, cookie_secure=True, server_secret=secret)


def test_env_example_secret_refused_in_production() -> None:
    example = (Path(__file__).resolve().parents[3] / ".env.example").read_text()
    line = next(x for x in example.splitlines() if x.startswith("TERVON_SERVER_SECRET="))
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cookie_secure=True, server_secret=line.split("=", 1)[1])


def test_env_example_secret_refused_without_cookie_secure() -> None:
    # Compose defaults cookie_secure to false: `cp .env.example .env` must still not start.
    example = (Path(__file__).resolve().parents[3] / ".env.example").read_text()
    line = next(x for x in example.splitlines() if x.startswith("TERVON_SERVER_SECRET="))
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        _settings(cookie_secure=False, server_secret=line.split("=", 1)[1])


@pytest.mark.parametrize(
    "secret",
    [
        "replace-me",
        "Change-Me",
        "CHANGEME",
        "secret",
        "generate-with-openssl-rand-hex-32",
        "GENERATE-WITH-OPENSSL-RAND-HEX-32",
        '"generate-with-openssl-rand-hex-32"',
        "  'replace-me'  ",
    ],
)
def test_placeholder_secret_refused_even_in_dev(secret: str) -> None:
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        _settings(cookie_secure=False, server_secret=secret)


def test_dev_default_and_short_secret_still_fine_in_dev(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("TERVON_SERVER_SECRET", raising=False)
    assert _settings().server_secret == DEV_SERVER_SECRET
    assert _settings(server_secret="short-but-random-Xk3").server_secret == "short-but-random-Xk3"


def test_random_secret_accepted_and_dev_default_fine_in_dev() -> None:
    s = Settings(_env_file=None, cookie_secure=True, server_secret=secrets.token_hex(32))
    assert s.cookie_secure
    assert Settings(_env_file=None, cookie_secure=False, server_secret=DEV_SERVER_SECRET)


def test_engine_memory_bytes_lower_bound() -> None:
    assert (
        Settings(_env_file=None, engine_memory_bytes=64_000_000).engine_memory_bytes == 64_000_000
    )
    with pytest.raises(ValidationError):
        Settings(_env_file=None, engine_memory_bytes=63_999_999)


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "field",
    [
        "auth_attempt_limit_per_hour",
        "register_limit_per_hour",
        "demo_session_limit_per_hour",
        "hourly_analysis_limit",
        "max_archive_files",
        "max_archive_uncompressed_bytes",
        "max_upload_bytes",
        "analysis_timeout_seconds",
        "max_concurrent_hashes",
        "hash_wait_seconds",
        "sse_poll_seconds",
    ],
)
def test_limits_must_be_positive(field: str) -> None:
    assert getattr(_settings(**{field: 1}), field) == 1
    for bad in (0, -1):
        with pytest.raises(ValidationError):
            _settings(**{field: bad})


@pytest.mark.parametrize(
    "secret", ['"replace-me"', "'change-me'", "  replace-me  ", ' "' + DEV_SERVER_SECRET + '" ']
)
def test_quoted_or_padded_placeholder_secret_refused(secret: str) -> None:
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        _settings(cookie_secure=True, server_secret=secret)


def test_secret_is_stripped_and_unquoted_once() -> None:
    raw = secrets.token_hex(32)
    s = _settings(cookie_secure=True, server_secret=f' "{raw}" ')
    assert s.server_secret == raw
    # Only one matching layer is removed; mismatched quotes are kept.
    assert _settings(server_secret="\"'x'\"").server_secret == "'x'"
    assert _settings(server_secret="\"x'").server_secret == "\"x'"


def test_sse_stream_caps() -> None:
    s = _settings()
    assert (s.max_sse_streams_per_principal, s.max_sse_streams_total) == (5, 100)
    for field in ("max_sse_streams_per_principal", "max_sse_streams_total"):
        with pytest.raises(ValidationError):
            _settings(**{field: 0})


def test_production_env_refuses_dev_secret_even_without_cookie_secure(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("TERVON_SERVER_SECRET", raising=False)
    assert _settings().env == "development"
    for secret in (DEV_SERVER_SECRET, "short-but-random-Xk3"):
        with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
            _settings(env="production", cookie_secure=False, server_secret=secret)
    with pytest.raises(ValidationError, match="TERVON_SERVER_SECRET"):
        _settings(env="production")  # the built-in default
    assert _settings(env="production", server_secret=secrets.token_hex(32)).env == "production"
