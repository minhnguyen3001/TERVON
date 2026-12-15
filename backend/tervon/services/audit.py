import re
from typing import Protocol
from uuid import UUID

from sqlalchemy.orm import Session

from tervon.db.models import AuditLog

_ACTION = re.compile(r"[a-z_]+(\.[a-z_]+)+")
# Identifiers only (e.g. "api_key:<uuid>"): no spaces, so no free-form content fits.
_TARGET = re.compile(r"[A-Za-z0-9_.:-]*")


class Actor(Protocol):
    @property
    def org_id(self) -> UUID: ...
    @property
    def user_id(self) -> UUID | None: ...


def audit(session: Session, actor: Actor, action: str, target: str | None) -> None:
    """Add one audit row to `session` (the caller commits). Never pass request content."""
    target = target or ""
    if len(action) > 64 or not _ACTION.fullmatch(action):
        raise ValueError("audit action must be a short dotted verb like 'auth.login'")
    if len(target) > 200 or not _TARGET.fullmatch(target):
        raise ValueError("audit target must be a short identifier")
    session.add(AuditLog(org_id=actor.org_id, user_id=actor.user_id, action=action, target=target))
