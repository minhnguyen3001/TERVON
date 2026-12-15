"""Per-visitor rate limiting keyed by a daily HMAC of the client IP (never the raw IP)."""

from datetime import UTC, datetime

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from tervon.core.config import Settings
from tervon.core.limits import WINDOW, check_and_count, hash_ip, window_start


def client_ip(request: Request, settings: Settings) -> str:
    """Socket peer address; X-Forwarded-For only behind `trusted_proxy_count` proxies."""
    peer = request.client.host if request.client else ""
    n = settings.trusted_proxy_count
    # Several header lines form one chain; the last line is the nearest proxy's.
    chain = ",".join(request.headers.getlist("x-forwarded-for"))
    hops = [h.strip() for h in chain.split(",") if h.strip()]
    # Each trusted proxy appends what it saw; entries further left are client-controlled.
    return hops[-n] if n and len(hops) >= n else peer


def enforce_limit(request: Request, db: Session, scope: str, limit: int) -> None:
    """Count this request against `scope` for the caller's IP; 429 once over `limit`.
    Commits the count so failed attempts (e.g. a wrong password) still use quota."""
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)
    visitor = hash_ip(client_ip(request, settings), now.date(), settings.server_secret.encode())
    allowed = check_and_count(db, f"{scope}:{visitor}", limit, now)
    db.commit()
    if not allowed:
        retry = int((window_start(now) + WINDOW - now).total_seconds()) + 1
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(retry)})
