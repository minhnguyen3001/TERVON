import secrets
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import update

from tervon.api.deps import DbSession, Principal, require_role
from tervon.core.security import token_hash
from tervon.db.models import ApiKey
from tervon.db.scoping import scoped
from tervon.services.audit import audit

router = APIRouter(prefix="/api-keys", tags=["api-keys"])

KeyAdmin = Annotated[Principal, Depends(require_role("owner", "admin"))]


class ApiKeyCreated(BaseModel):
    id: UUID
    prefix: str
    key: str  # shown once; only its sha256 is stored


@router.post("", status_code=201)
def create_api_key(principal: KeyAdmin, db: DbSession) -> ApiKeyCreated:
    prefix = secrets.token_hex(4)
    raw = f"tvn_{prefix}_{secrets.token_urlsafe(32)}"
    key = ApiKey(
        org_id=principal.org_id, user_id=principal.user_id, prefix=prefix, key_hash=token_hash(raw)
    )
    db.add(key)
    db.flush()
    audit(db, principal, "api_key.create", f"api_key:{key.id}")
    db.commit()
    return ApiKeyCreated(id=key.id, prefix=prefix, key=raw)


@router.delete("/{key_id}", status_code=204)
def revoke_api_key(key_id: UUID, principal: KeyAdmin, db: DbSession) -> None:
    stmt = (
        update(ApiKey)
        .where(ApiKey.id == key_id, ApiKey.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
        .returning(ApiKey.id)
    )
    if db.scalar(scoped(stmt, ApiKey, principal.org_id)) is None:
        raise HTTPException(404, "API key not found")
    audit(db, principal, "api_key.revoke", f"api_key:{key_id}")
    db.commit()
