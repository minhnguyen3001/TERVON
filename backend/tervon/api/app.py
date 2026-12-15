import logging
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from tervon.api.routes import api_keys, auth, health
from tervon.core.config import Settings, get_settings

log = logging.getLogger("tervon.api")

SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="TERVON API")
    app.state.settings = settings or get_settings()
    for module in (health, auth, api_keys):
        app.include_router(module.router, prefix="/api/v1")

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
