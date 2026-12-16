import threading
import time
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

import tervon.api.app as app_mod
from tervon.api.app import create_app
from tervon.core.config import Settings
from tervon.workers.purge import purge_expired


def _settings() -> Settings:
    return Settings(_env_file=None)  # type: ignore[call-arg]


def test_api_lifespan_runs_purge(db_engine: Engine, caplog: pytest.LogCaptureFixture) -> None:
    calls: list[int] = []
    ran_twice = threading.Event()

    def purge() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("secret-payload-xyz")  # one bad tick must not stop the loop
        with Session(db_engine) as s:
            purge_expired(s, datetime.now(UTC))
        if len(calls) >= 3:
            ran_twice.set()

    app = create_app(_settings(), purge=purge, purge_interval_seconds=0.01)
    with TestClient(app) as client:
        assert ran_twice.wait(5)
        assert client.get("/api/v1/health").status_code == 200  # the API still serves
    stopped_at = len(calls)
    time.sleep(0.1)
    assert len(calls) == stopped_at  # the timer stops with the app
    assert "RuntimeError" in caplog.text
    assert "secret-payload-xyz" not in caplog.text


def test_default_purge_uses_the_apps_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "postgresql+psycopg://u:p@db.invalid/only-this-app"
    seen = threading.Event()
    urls: list[str] = []

    def fake_purge_once(database_url: str) -> int:
        urls.append(database_url)
        seen.set()
        return 0

    monkeypatch.setattr(app_mod, "purge_once", fake_purge_once)
    with TestClient(create_app(Settings(_env_file=None, database_url=url))):  # type: ignore[call-arg]
        assert seen.wait(5)
    assert set(urls) == {url}
