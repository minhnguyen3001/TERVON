from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from tervon.api.deps import DbSession, Principal
from tervon.api.routes.auth import MeOut, me_out, start_session
from tervon.api.visitor import enforce_limit
from tervon.core.config import Settings
from tervon.core.limits import claim_challenge, make_challenge, verify_pow
from tervon.db.models import Organization, User
from tervon.services.audit import audit

router = APIRouter(prefix="/demo", tags=["demo"])


class ChallengeOut(BaseModel):
    token: str
    difficulty_bits: int


class DemoSessionIn(BaseModel):
    token: str = Field(max_length=200)
    nonce: str = Field(max_length=64)


@router.get("/challenge")
def challenge(request: Request) -> ChallengeOut:
    settings: Settings = request.app.state.settings
    ch = make_challenge(
        datetime.now(UTC), settings.server_secret.encode(), settings.pow_difficulty_bits
    )
    return ChallengeOut(token=ch.token, difficulty_bits=ch.difficulty_bits)


@router.post("/session", status_code=201)
def create_demo_session(
    body: DemoSessionIn, request: Request, response: Response, db: DbSession
) -> MeOut:
    """Solved proof-of-work -> a throwaway demo org, one anonymous analyst, a session."""
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)
    if not verify_pow(body.token, body.nonce, settings.server_secret.encode(), now):
        raise HTTPException(400, "Invalid or expired challenge")
    enforce_limit(request, db, "demo", settings.demo_session_limit_per_hour)
    if not claim_challenge(db, body.token, now):
        db.commit()
        raise HTTPException(400, "Invalid or expired challenge")
    org = Organization(kind="demo", expires_at=now + timedelta(seconds=settings.demo_ttl_seconds))
    db.add(org)
    db.flush()
    user = User(org_id=org.id, role="analyst", is_anonymous=True)
    db.add(user)
    db.flush()
    audit(db, Principal(user.id, org.id, user.role, True), "demo.start", f"user:{user.id}")
    # The org lives exactly as long as its one session.
    org.expires_at = start_session(db, request, response, user, settings.demo_ttl_seconds)
    db.commit()
    return me_out(user)
