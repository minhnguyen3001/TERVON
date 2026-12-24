"""The analysis worker. `python -m tervon.workers.main` runs it until SIGTERM or SIGINT.

Engines run isolated per Settings.isolation_mode; "strict" needs Linux. On macOS run the worker
with TERVON_ISOLATION_MODE=none (local development only: no network isolation).
"""

import logging
import signal
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from tervon.core.config import get_settings
from tervon.db.session import get_engine
from tervon.workers.isolation import harden_process
from tervon.workers.purge import purge_expired
from tervon.workers.queue import claim_next, reap_stuck
from tervon.workers.runner import Runner, process, run_configured

log = logging.getLogger(__name__)


def run_once(session: Session, runner: Runner = run_configured) -> bool:
    """Claim and process one job. Returns False when the queue was empty."""
    job = claim_next(session)
    if job is None:
        return False
    process(session, job.id, runner)
    return True


def run_worker(
    session_factory: Callable[[], Session],
    stop: threading.Event,
    *,
    idle_seconds: float = 1.0,
    purge_every_seconds: float = 60.0,
    max_iterations: int | None = None,
    runner: Runner = run_configured,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    last_purge: float | None = None
    done = 0
    while not stop.is_set() and (max_iterations is None or done < max_iterations):
        done += 1
        busy = False
        with session_factory() as session:
            try:
                now = clock()
                if last_purge is None or now - last_purge >= purge_every_seconds:
                    last_purge = now
                    purge_expired(session, datetime.now(UTC))
                    # Past any live job's bound: each engine child stops at the analysis
                    # timeout, and an event comes before each child (crash search too).
                    reap_stuck(session, 2 * get_settings().analysis_timeout_seconds + 60)
                busy = run_once(session, runner)
            except Exception as exc:  # one bad job or a DB blip must not stop the worker
                session.rollback()
                log.warning("worker iteration failed: %s", type(exc).__name__)
        if not busy:
            stop.wait(idle_seconds)  # wakes early on shutdown


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    harden_process()  # engine children share our uid: keep our /proc environ and memory closed
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run_worker(lambda: Session(get_engine()), stop)


if __name__ == "__main__":
    main()
