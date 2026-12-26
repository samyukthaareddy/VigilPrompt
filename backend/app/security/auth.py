"""API key authentication and role permissions.

Identity comes from the key alone. Request bodies cannot name a user, tenant or role.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.core.errors import SecurityUnavailable, Unauthenticated
from app.core.types import Operation, Principal
from app.database.session import Database
from app.models.tables import ApiKey, User

ROLE_PERMISSIONS: dict[str, frozenset[Operation]] = {
    "admin": frozenset(Operation),
    "approver": frozenset({Operation.READ}),
    "analyst": frozenset({Operation.READ}),
    "operator": frozenset({Operation.READ, Operation.WRITE, Operation.SEND, Operation.EXPORT}),
    "member": frozenset({Operation.READ, Operation.WRITE}),
}


class Authenticator:
    def __init__(self, db: Database, secret: str) -> None:
        self._db = db
        self._secret = secret.encode()

    def _hash(self, key: str) -> str:
        return hmac.new(self._secret, key.encode(), hashlib.sha256).hexdigest()

    def issue_key(self, user_id: str) -> str:
        """Create a key and return it once. Only its keyed hash is stored."""
        key = f"vp_{secrets.token_urlsafe(32)}"
        with self._db.session() as session:
            session.add(ApiKey(user_id=user_id, key_hash=self._hash(key)))
        return key

    def authenticate(self, key: str | None) -> Principal:
        if not key or not key.startswith("vp_") or len(key) > 200:
            raise Unauthenticated("A valid API key is required")
        try:
            with self._db.session() as session:
                user = session.scalar(
                    select(User)
                    .join(ApiKey, ApiKey.user_id == User.id)
                    .where(
                        ApiKey.key_hash == self._hash(key),
                        ApiKey.revoked.is_(False),
                        User.active.is_(True),
                    )
                )
        except SQLAlchemyError as error:
            raise SecurityUnavailable("Authentication is unavailable") from error
        if user is None:
            raise Unauthenticated("A valid API key is required")
        permissions = [ROLE_PERMISSIONS.get(role, frozenset()) for role in user.roles]
        return Principal(
            user_id=user.id,
            tenant_id=user.tenant_id,
            roles=frozenset(user.roles),
            permissions=frozenset().union(*permissions),
        )
