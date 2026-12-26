"""Shared fixtures. Each test gets its own in-memory database and no network."""

from collections.abc import Callable, Iterator

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from app.audit.service import RequestContext
from app.config.settings import Settings
from app.core.container import Services, build_services
from app.core.types import Principal
from app.database.seed import USERS, seed
from app.database.session import Database
from app.gateway.providers import ModelReply
from app.injection.ml import InjectionClassifier
from app.models.tables import Base
from app.security.auth import ROLE_PERMISSIONS
from app.tools.registry import Action


class ScriptedProvider:
    """Returns the given replies in order and remembers what it was sent."""

    name = "scripted"

    def __init__(self, *replies: ModelReply | str | Action) -> None:
        self.replies = list(replies)
        self.seen: list[str] = []

    def complete(self, messages, tools, options=None) -> ModelReply:
        self.seen.append(str(messages))
        reply = self.replies.pop(0) if self.replies else "Done."
        if isinstance(reply, str):
            return ModelReply(text=reply)
        if isinstance(reply, Action):
            return ModelReply(actions=[reply])
        return reply


@pytest.fixture(scope="session")
def classifier() -> InjectionClassifier:
    return InjectionClassifier()


@pytest.fixture
def settings() -> Settings:
    return Settings(
        environment="test",
        database_url="sqlite://",
        secret_key=SecretStr("test-secret"),
        vault_key=SecretStr(Fernet.generate_key().decode()),
        ner_enabled=False,
        rate_limit_per_minute=10_000,
        _env_file=None,
    )


@pytest.fixture
def services(settings: Settings, classifier: InjectionClassifier) -> Iterator[Services]:
    db = Database(settings.database_url)
    Base.metadata.create_all(db.engine)
    seed(db)
    yield build_services(settings, db=db, scorers=[classifier])
    db.engine.dispose()


@pytest.fixture
def who() -> Callable[[str], Principal]:
    def find(user_id: str) -> Principal:
        _, tenant, _, roles = next(user for user in USERS if user[0] == user_id)
        return Principal(
            user_id=user_id,
            tenant_id=tenant,
            roles=frozenset(roles),
            permissions=frozenset().union(*(ROLE_PERMISSIONS[role] for role in roles)),
        )

    return find


@pytest.fixture
def context() -> RequestContext:
    return RequestContext(request_id="req-1", correlation_id="cor-1")
