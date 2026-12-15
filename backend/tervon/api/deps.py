from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from tervon.core.security import token_hash
from tervon.db.models import ApiKey, AuthSession, User
from tervon.db.session import get_session

SESSION_COOKIE = "tervon_session"

DbSession = Annotated[Session, Depends(get_session)]


@dataclass(frozen=True)
class Principal:
    user_id: UUID
    org_id: UUID
    role: str
    is_anonymous: bool


def current_principal(request: Request, db: DbSession) -> Principal:
    """The caller, from an `Authorization: Bearer <api key>` header or the session cookie."""
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    cookie = request.cookies.get(SESSION_COOKIE)
    if scheme.lower() == "bearer" and credential:
        stmt = (
            select(User)
            .join(ApiKey, ApiKey.user_id == User.id)
            .where(ApiKey.key_hash == token_hash(credential), ApiKey.revoked_at.is_(None))
        )
    elif cookie:
        stmt = (
            select(User)
            .join(AuthSession, AuthSession.user_id == User.id)
            .where(
                AuthSession.token_hash == token_hash(cookie),
                AuthSession.expires_at > datetime.now(UTC),
            )
        )
    else:
        raise HTTPException(401, "Not authenticated")
    user = db.scalar(stmt)
    if user is None:
        raise HTTPException(401, "Not authenticated")
    return Principal(user.id, user.org_id, user.role, user.is_anonymous)


CurrentPrincipal = Annotated[Principal, Depends(current_principal)]


def require_role(*roles: str) -> Callable[[Principal], Principal]:
    """Dependency factory: 403 unless the caller has one of `roles`."""

    def dependency(principal: CurrentPrincipal) -> Principal:
        if principal.role not in roles:
            raise HTTPException(403, "Forbidden")
        return principal

    return dependency
