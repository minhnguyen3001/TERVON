from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, create_engine

import tervon.db.models  # noqa: F401  (registers every table on Base.metadata)
from tervon.core.config import get_settings
from tervon.db.base import Base

config = context.config
# Tests pass their own connection; leave their logging alone.
if config.config_file_name is not None and "connection" not in config.attributes:
    fileConfig(config.config_file_name)


def _run(connection: Connection) -> None:
    # No schema is hardcoded: tables land in the connection's search_path schema.
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    context.configure(
        url=get_settings().database_url, target_metadata=Base.metadata, literal_binds=True
    )
    with context.begin_transaction():
        context.run_migrations()
elif (conn := config.attributes.get("connection")) is not None:
    _run(conn)
else:
    engine = create_engine(get_settings().database_url)
    with engine.connect() as connection:
        _run(connection)
    engine.dispose()
