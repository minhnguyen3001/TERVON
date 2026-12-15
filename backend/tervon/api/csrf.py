"""Reject cross-site browser writes. CORS stays closed; this guards cookie-authenticated
state changes against other sites. Non-browser clients send neither header and pass."""

from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import Request, Response
from fastapi.responses import JSONResponse

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def is_cross_site(request: Request, allowed_origins: list[str]) -> bool:
    if request.method not in _WRITE_METHODS:
        return False
    origin = request.headers.get("origin")
    if origin is not None:
        same_host = urlsplit(origin).netloc == request.headers.get("host", "")
        return not same_host and origin.rstrip("/") not in allowed_origins
    return request.headers.get("sec-fetch-site") == "cross-site"


async def origin_check(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    if is_cross_site(request, request.app.state.settings.allowed_origins):
        return JSONResponse({"detail": "Cross-site request refused"}, status_code=403)
    return await call_next(request)
