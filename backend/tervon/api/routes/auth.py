import re
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import AfterValidator, BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from tervon.api.deps import SESSION_COOKIE, CurrentPrincipal, DbSession, Principal
from tervon.api.visitor import enforce_limit
from tervon.core.config import Settings
from tervon.core.security import (
    DUMMY_HASH,
    hash_password,
    new_token,
    token_hash,
    verify_password,
)
from tervon.db.models import AuthSession, Organization, User
from tervon.services.audit import audit

router = APIRouter(prefix="/auth", tags=["auth"])

_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _normalize_email(value: str) -> str:
    # The DB unique index is case-sensitive, so every write and lookup uses this form.
    value = value.strip().lower()
    if len(value) > 320 or not _EMAIL.fullmatch(value):
        raise ValueError("not a valid email address")
    return value


Email = Annotated[str, AfterValidator(_normalize_email)]


class RegisterIn(BaseModel):
    email: Email
    password: str = Field(min_length=12, max_length=128)


class LoginIn(BaseModel):
    email: Email
    password: str = Field(max_length=128)


class MeOut(BaseModel):
    user_id: UUID
    org_id: UUID
    role: str
    is_anonymous: bool
    email: str | None


def me_out(user: User) -> MeOut:
    return MeOut(
        user_id=user.id,
        org_id=user.org_id,
        role=user.role,
        is_anonymous=user.is_anonymous,
        email=user.email,
    )


def _principal(user: User) -> Principal:
    return Principal(user.id, user.org_id, user.role, user.is_anonymous)


def start_session(
    db: Session, request: Request, response: Response, user: User, ttl_seconds: int | None = None
) -> datetime:
    """Add a session row and set the cookie; returns its expiry. Default TTL: session_ttl."""
    settings: Settings = request.app.state.settings
    ttl = ttl_seconds or settings.session_ttl_seconds
    raw, hashed = new_token()
    expires = datetime.now(UTC) + timedelta(seconds=ttl)
    db.add(AuthSession(token_hash=hashed, user_id=user.id, expires_at=expires))
    response.set_cookie(
        SESSION_COOKIE,
        raw,
        max_age=ttl,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return expires


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: DbSession) -> MeOut:
    enforce_limit(request, db, "register", request.app.state.settings.register_limit_per_hour)
    with request.app.state.hash_slots:
        password_hash = hash_password(body.password)
    org = Organization(kind="standard")
    db.add(org)
    db.flush()
    user = User(org_id=org.id, email=body.email, password_hash=password_hash, role="owner")
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email already registered") from None
    audit(db, _principal(user), "auth.register", f"user:{user.id}")
    start_session(db, request, response, user)
    db.commit()
    return me_out(user)


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DbSession) -> MeOut:
    limit = request.app.state.settings.auth_attempt_limit_per_hour
    enforce_limit(request, db, "login", limit)
    user = db.scalar(select(User).where(User.email == body.email))
    hashed = user.password_hash if user and user.password_hash else DUMMY_HASH
    # Always run one verification so unknown emails and wrong passwords take the same time.
    with request.app.state.hash_slots:
        ok = verify_password(body.password, hashed)
    if not ok or user is None or hashed is DUMMY_HASH:
        raise HTTPException(401, "Invalid email or password")
    audit(db, _principal(user), "auth.login", f"user:{user.id}")
    start_session(db, request, response, user)
    db.commit()
    return me_out(user)


@router.post("/logout", status_code=204)
def logout(
    principal: CurrentPrincipal, request: Request, response: Response, db: DbSession
) -> None:
    if cookie := request.cookies.get(SESSION_COOKIE):
        db.execute(delete(AuthSession).where(AuthSession.token_hash == token_hash(cookie)))
    audit(db, principal, "auth.logout", f"user:{principal.user_id}")
    db.commit()
    settings: Settings = request.app.state.settings
    response.delete_cookie(
        SESSION_COOKIE, path="/", httponly=True, samesite="lax", secure=settings.cookie_secure
    )


@router.get("/me")
def me(principal: CurrentPrincipal, db: DbSession) -> MeOut:
    user = db.get(User, principal.user_id)
    if user is None:
        raise HTTPException(401, "Not authenticated")
    return me_out(user)
