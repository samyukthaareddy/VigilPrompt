"""Alembic environment. The database URL comes from the application settings."""

from alembic import context
from app.config.settings import get_settings
from app.database.session import Database
from app.models.tables import Base


def run() -> None:
    # Tests pass their own connection.
    connection = context.config.attributes.get("connection")
    if connection is not None:
        _migrate(connection)
        return
    database = Database(get_settings().database_url)
    with database.engine.connect() as connection:
        _migrate(connection)
        connection.commit()
    database.engine.dispose()


def _migrate(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        compare_type=True,
        render_as_batch=connection.dialect.name == "sqlite",
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline migrations are not supported")
run()
