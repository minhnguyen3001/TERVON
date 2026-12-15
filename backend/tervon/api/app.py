import logging
import threading
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from tervon.api.csrf import origin_check
from tervon.api.routes import analyses, api_keys, auth, dashboard, demo, health, samples
from tervon.api.routes.analyses import StreamSlots
from tervon.core.config import Settings, get_settings

log = logging.getLogger("tervon.api")

SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="TERVON API")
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
