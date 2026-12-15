from typing import Any
from uuid import UUID

from sqlalchemy import Select

from tervon.db.base import Base


def scoped[*Ts](stmt: Select[*Ts], model: type[Base], org_id: UUID) -> Select[*Ts]:
    """Restrict `stmt` to rows of `model` that belong to `org_id`."""
    column: Any = model.__table__.c.get("org_id")
    if column is None:
        raise TypeError(f"{model.__name__} has no org_id column; it cannot be scoped to an org")
    return stmt.where(column == org_id)
