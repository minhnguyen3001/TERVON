import asyncio
import contextlib
import logging
import threading
from collections.abc import AsyncIterator, Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from tervon.api.csrf import origin_check
from tervon.api.routes import analyses, api_keys, auth, dashboard, demo, health, samples
from tervon.api.routes.analyses import StreamSlots
from tervon.core.config import Settings, get_settings
from tervon.workers.purge import purge_once

log = logging.getLogger("tervon.api")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


async def _purge_forever(purge: Callable[[], object], interval: float) -> None:
    """Purge now and then every `interval` seconds; idempotent, so several API processes and
    the worker may all run it."""
    while True:
        try:
            # to_thread cannot be cancelled mid-call: on shutdown the thread still finishes its
            # one short transaction. Acceptable.
            await asyncio.to_thread(purge)
        except Exception as exc:  # a DB blip must not stop the timer or the API
            log.warning("purge failed: %s", type(exc).__name__)
        await asyncio.sleep(interval)


def create_app(
    settings: Settings | None = None,
    *,
    purge: Callable[[], object] | None = None,
    purge_interval_seconds: float = 60.0,
) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Stale queued payloads go even when no worker runs.
        job = purge or (lambda: purge_once(app.state.settings.database_url))
        task = asyncio.create_task(_purge_forever(job, purge_interval_seconds))
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="TERVON API", lifespan=lifespan)
    app.state.settings = settings = settings or get_settings()
    # Bounds concurrent Argon2 work (sync routes run in a thread pool).
    app.state.hash_slots = threading.BoundedSemaphore(settings.max_concurrent_hashes)
    app.state.sse_slots = StreamSlots(
        settings.max_sse_streams_per_principal, settings.max_sse_streams_total
    )
    for module in (health, auth, api_keys, demo, analyses, samples, dashboard):
        app.include_router(module.router, prefix="/api/v1")
    # Added first so it runs inside security_headers and its 403 gets the headers too.
    app.middleware("http")(origin_check)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> Response:
        # FastAPI's default body echoes the caller's input (and our field layout): fixed text only.
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            response = await call_next(request)
        except Exception as exc:
            # Log only type and path: never bodies, headers or query strings.
            log.error("unhandled %s at %s", type(exc).__name__, request.url.path)
            response = JSONResponse({"detail": "Internal Server Error"}, status_code=500)
        response.headers.update(SECURITY_HEADERS)
        return response

    return app
