from typing import Any, cast
from uuid import UUID

from sqlalchemy import Delete, Select, Update

from tervon.db.base import Base


def scoped[S: (Select[*tuple[Any, ...]] | Update | Delete)](
    stmt: S, model: type[Base], org_id: UUID
) -> S:
    """Restrict a SELECT, UPDATE or DELETE on `model` to rows that belong to `org_id`."""
    column: Any = model.__table__.c.get("org_id")
    if column is None:
        raise TypeError(f"{model.__name__} has no org_id column; it cannot be scoped to an org")
    return cast(S, stmt.where(column == org_id))
