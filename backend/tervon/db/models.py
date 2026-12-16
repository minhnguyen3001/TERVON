import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    Enum,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from tervon.db.base import Base, UUIDPk
from tervon.limits import FINDING_LIMITS, SEVERITIES

ORG_KINDS = ("standard", "demo")
ROLES = ("owner", "admin", "analyst", "viewer")
ANALYSIS_STATUSES = ("queued", "running", "succeeded", "failed", "expired")


def _choice(name: str, values: tuple[str, ...]) -> Enum:
    """A VARCHAR limited to `values` by a CHECK constraint (no native PG enum type)."""
    return Enum(*values, name=name, native_enum=False, create_constraint=True)


def _org_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("organization.id", ondelete="CASCADE"), index=True)


def _analysis_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("analysis.id", ondelete="CASCADE"), index=True)


def _created_at() -> Mapped[datetime]:
    return mapped_column(server_default=func.now())


class Organization(UUIDPk, Base):
    __tablename__ = "organization"
    __table_args__ = (
        CheckConstraint("kind <> 'demo' OR expires_at IS NOT NULL", name="demo_expires"),
    )

    kind: Mapped[str] = mapped_column(_choice("org_kind", ORG_KINDS), default="standard")
    expires_at: Mapped[datetime | None] = mapped_column(index=True)
    created_at: Mapped[datetime] = _created_at()


class User(UUIDPk, Base):
    __tablename__ = "user_account"

    org_id: Mapped[uuid.UUID] = _org_fk()
    email: Mapped[str | None] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(_choice("user_role", ROLES))
    is_anonymous: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = _created_at()


class AuthSession(UUIDPk, Base):
    __tablename__ = "auth_session"

    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("user_account.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(index=True)
    created_at: Mapped[datetime] = _created_at()


class ApiKey(UUIDPk, Base):
    __tablename__ = "api_key"

    org_id: Mapped[uuid.UUID] = _org_fk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("user_account.id", ondelete="CASCADE"), index=True
    )
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True)
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created_at()


class Analysis(UUIDPk, Base):
    __tablename__ = "analysis"
    __table_args__ = (
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_range"),
        Index("ix_analysis_org_id_started_at", "org_id", "started_at"),
    )

    org_id: Mapped[uuid.UUID] = _org_fk()
    input_type: Mapped[str] = mapped_column(String(32))
    filename: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(
        _choice("analysis_status", ANALYSIS_STATUSES), default="queued", index=True
    )
    progress: Mapped[int] = mapped_column(default=0)
    # Short, content-free error summary; never raw input.
    error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = _created_at()
    # When a worker claimed it; the queue serves the org claimed longest ago first.
    started_at: Mapped[datetime | None]


class AnalysisPayload(Base):
    __tablename__ = "analysis_payload"

    # One payload per analysis, deleted once analysis finishes.
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis.id", ondelete="CASCADE"), primary_key=True
    )
    data: Mapped[bytes] = mapped_column(LargeBinary)


class AnalysisEvent(UUIDPk, Base):
    __tablename__ = "analysis_event"
    __table_args__ = (
        UniqueConstraint("analysis_id", "seq"),
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_range"),
    )

    # Indexed through the (analysis_id, seq) unique constraint.
    analysis_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("analysis.id", ondelete="CASCADE"))
    seq: Mapped[int]
    message: Mapped[str] = mapped_column(String(500))
    progress: Mapped[int]
    created_at: Mapped[datetime] = _created_at()


class Finding(UUIDPk, Base):
    __tablename__ = "finding"

    org_id: Mapped[uuid.UUID] = _org_fk()
    analysis_id: Mapped[uuid.UUID] = _analysis_fk()
    file_path: Mapped[str | None] = mapped_column(String(FINDING_LIMITS["file_path"]))
    line_start: Mapped[int | None]
    line_end: Mapped[int | None]
    category: Mapped[str] = mapped_column(String(FINDING_LIMITS["category"]))
    cwe: Mapped[str | None] = mapped_column(String(FINDING_LIMITS["cwe"]))
    severity: Mapped[str] = mapped_column(_choice("severity", SEVERITIES), index=True)
    prediction: Mapped[str | None] = mapped_column(String(FINDING_LIMITS["prediction"]))
    confidence: Mapped[float | None]
    evidence: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    rule_id: Mapped[str | None] = mapped_column(String(FINDING_LIMITS["rule_id"]))
    plain: Mapped[str | None] = mapped_column(Text)
    engine: Mapped[str] = mapped_column(String(FINDING_LIMITS["engine"]))
    engine_version: Mapped[str] = mapped_column(String(FINDING_LIMITS["engine_version"]))
    created_at: Mapped[datetime] = _created_at()


class Indicator(UUIDPk, Base):
    __tablename__ = "indicator"

    org_id: Mapped[uuid.UUID] = _org_fk()
    analysis_id: Mapped[uuid.UUID] = _analysis_fk()
    kind: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(String(2048))


class AuditLog(UUIDPk, Base):
    """Who did what to which object. Deliberately has no column able to hold user content."""

    __tablename__ = "audit_log"

    org_id: Mapped[uuid.UUID] = _org_fk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("user_account.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str] = mapped_column(String(64))
    # A short identifier (e.g. "analysis:<uuid>"), never free-form content.
    target: Mapped[str] = mapped_column(String(200))
    at: Mapped[datetime] = _created_at()


class RateLimit(UUIDPk, Base):
    __tablename__ = "rate_limit"
    __table_args__ = (UniqueConstraint("key_hash", "window_start"),)

    key_hash: Mapped[str] = mapped_column(String(128))
    window_start: Mapped[datetime] = mapped_column(index=True)
    count: Mapped[int] = mapped_column(default=0)
