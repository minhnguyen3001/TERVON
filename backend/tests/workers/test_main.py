import signal
import threading
from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

import tervon.workers.main as main_mod
from tervon.core.config import Settings
from tervon.db.models import Analysis, Organization
from tervon.intake.types import InputType
from tervon.workers.queue import enqueue
from tervon.workers.runner import process as real_process
from tervon.workers.runner import run_direct


def _enqueue(db: Session, n: int) -> list[Any]:
    org = Organization()
    db.add(org)
    db.commit()
    return [enqueue(db, org.id, InputType.EMAIL, None, b"x").id for _ in range(n)]


def test_loop_survives_a_failing_job(
    db_engine: Engine, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = _enqueue(db, 2)
    calls: list[Any] = []

    def process(session: Session, analysis_id: Any, runner: Any) -> None:
        calls.append(analysis_id)
        if len(calls) == 1:
            raise RuntimeError("boom")
        real_process(session, analysis_id, runner)

    monkeypatch.setattr(main_mod, "process", process)
    main_mod.run_worker(
        lambda: Session(db_engine),
        threading.Event(),
        idle_seconds=0,
        max_iterations=3,
        runner=run_direct,
    )
    assert calls == ids
    db.expire_all()
    assert db.get(Analysis, ids[1]).status == "succeeded"  # type: ignore[union-attr]


def test_loop_purges_about_every_minute(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    purges: list[datetime] = []

    def fake_purge(session: Session, now: datetime) -> int:
        purges.append(now)
        return 0

    monkeypatch.setattr(main_mod, "purge_expired", fake_purge)
    clock = iter([0.0, 30.0, 61.0, 90.0, 125.0])
    main_mod.run_worker(
        lambda: Session(db_engine),
        threading.Event(),
        idle_seconds=0,
        max_iterations=5,
        clock=lambda: next(clock),
    )
    assert len(purges) == 3  # at 0s, 61s and 125s


def test_loop_stops_when_stop_is_set(db_engine: Engine) -> None:
    stop = threading.Event()
    stop.set()
    main_mod.run_worker(lambda: Session(db_engine), stop, idle_seconds=0)  # returns at once


def test_main_sigterm_sets_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []

    def fake_run_worker(factory: Any, stop: threading.Event, **_: Any) -> None:
        signal.raise_signal(signal.SIGTERM)
        seen.append(stop.is_set())

    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    hardened: list[bool] = []
    monkeypatch.setattr(main_mod, "harden_process", lambda: hardened.append(True))
    monkeypatch.setattr(main_mod, "run_worker", fake_run_worker)
    try:
        main_mod.main()
    finally:
        for s, handler in saved.items():
            signal.signal(s, handler)
    assert seen == [True]
    assert hardened == [True]  # the worker is made non-dumpable before any job runs


def test_loop_reaps_stuck_jobs_on_each_purge_tick(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[float] = []

    def fake_reap(session: Session, older_than_s: float) -> int:
        calls.append(older_than_s)
        return 0

    monkeypatch.setattr(main_mod, "reap_stuck", fake_reap)
    monkeypatch.setattr(main_mod, "get_settings", lambda: Settings(analysis_timeout_seconds=30))
    clock = iter([0.0, 30.0, 61.0])
    main_mod.run_worker(
        lambda: Session(db_engine),
        threading.Event(),
        idle_seconds=0,
        max_iterations=3,
        clock=lambda: next(clock),
    )
    assert calls == [120.0, 120.0]  # at start and at 61s; 2 * timeout + 60
