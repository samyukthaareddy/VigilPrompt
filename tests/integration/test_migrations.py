"""The migration builds the same schema as the models and protects the audit log."""

import os
from collections.abc import Iterator

import pytest
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from alembic import command
from app.audit.service import AuditService, RequestContext
from app.config.settings import ROOT
from app.core.types import Principal
from app.database.seed import seed
from app.database.session import Database
from app.models.tables import Base


@pytest.fixture
def migrated() -> Iterator[Database]:
    # CI also sets VIGIL_TEST_DATABASE_URL to an empty PostgreSQL database.
    db = Database(os.environ.get("VIGIL_TEST_DATABASE_URL", "sqlite://"))
    config = Config(str(ROOT / "alembic.ini"))
    with db.engine.connect() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        connection.commit()
    yield db
    with db.engine.connect() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "base")
        connection.commit()
    db.engine.dispose()


def test_migration_matches_the_models(migrated: Database) -> None:
    with migrated.engine.connect() as connection:
        context = MigrationContext.configure(connection)
        assert compare_metadata(context, Base.metadata) == []


def test_the_database_refuses_to_change_audit_records(migrated: Database) -> None:
    assert seed(migrated) is True
    assert seed(migrated) is False
    audit = AuditService(migrated, "secret", 30)
    who = Principal(user_id="acme-admin", tenant_id="acme")
    context = RequestContext(request_id="r", correlation_id="c")
    for _ in range(3):
        audit.record(who, context, "e", "allow", 1, detail={"n": 1.5, "s": "é"})
    for statement in (
        "UPDATE audit_records SET enforcement = 'deny'",
        "DELETE FROM audit_records",
    ):
        with pytest.raises(DatabaseError), migrated.engine.begin() as connection:
            connection.execute(text(statement))
    status = audit.verify("acme")
    assert (status.valid, status.checked) == (True, 3)
