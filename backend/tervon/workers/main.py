"""The analysis worker. `python -m tervon.workers.main` runs it until SIGTERM or SIGINT."""

import logging
import signal
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from tervon.db.session import get_engine
from tervon.workers.purge import purge_expired
from tervon.workers.queue import claim_next
from tervon.workers.runner import Runner, process, run_direct

log = logging.getLogger(__name__)


def run_once(session: Session, runner: Runner = run_direct) -> bool:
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
    runner: Runner = run_direct,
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
                busy = run_once(session, runner)
            except Exception as exc:  # one bad job or a DB blip must not stop the worker
                session.rollback()
                log.warning("worker iteration failed: %s", type(exc).__name__)
        if not busy:
            stop.wait(idle_seconds)  # wakes early on shutdown


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run_worker(lambda: Session(get_engine()), stop)


if __name__ == "__main__":
    main()
