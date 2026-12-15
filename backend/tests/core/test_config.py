import os

from tervon.core.config import Settings, get_settings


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


def test_settings_read_tervon_env_prefix(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("TERVON_DATABASE_URL", "postgresql+psycopg://u:p@db/x")
    assert Settings().database_url == "postgresql+psycopg://u:p@db/x"


def test_get_settings_is_cached() -> None:
    assert get_settings() is get_settings()
