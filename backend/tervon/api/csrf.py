"""Reject cross-site browser writes. CORS stays closed; this guards cookie-authenticated
state changes against other sites. Non-browser clients send neither header and pass."""

from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import Request, Response
from fastapi.responses import JSONResponse

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_DEFAULT_PORTS = {"http": 80, "https": 443}
# A browser extension's origin has no port. It matches only if listed in allowed_origins; it is
# never the API's own origin, so any other extension ID is refused like any other site.
_PORTLESS = {"chrome-extension"}

Origin = tuple[str, str, int | None]


def _origin(url: str) -> Origin | None:
    """(scheme, host, port) with case and default ports normalised; None if unparseable
    (including the opaque origin "null")."""
    try:
        parts = urlsplit(url.strip().lower())
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    if parts.scheme in _PORTLESS:
        return (parts.scheme, parts.hostname, None) if port is None else None
    if parts.scheme not in _DEFAULT_PORTS:
        return None
    return parts.scheme, parts.hostname, port or _DEFAULT_PORTS[parts.scheme]


def is_cross_site(request: Request, allowed_origins: list[str]) -> bool:
    if request.method not in _WRITE_METHODS:
        return False
    origin = request.headers.get("origin")
    if origin is not None:
        theirs = _origin(origin)
        # Behind a TLS proxy the scheme seen here is the proxy's: run uvicorn with
        # --proxy-headers or list the public origin in allowed_origins.
        ours = _origin(f"{request.url.scheme}://{request.headers.get('host', '')}")
        allowed = {_origin(o) for o in allowed_origins}
        return theirs is None or (theirs != ours and theirs not in allowed)
    return request.headers.get("sec-fetch-site") == "cross-site"


async def origin_check(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    if is_cross_site(request, request.app.state.settings.allowed_origins):
        return JSONResponse({"detail": "Cross-site request refused"}, status_code=403)
    return await call_next(request)
