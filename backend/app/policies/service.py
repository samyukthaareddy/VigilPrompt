"""Versioned policies.

Versions are immutable. Editing creates a new version, and activation and rollback only move the
active flag. When no valid policy can be loaded the service raises, so callers fail closed.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.core.errors import Conflict, NotFound, SecurityUnavailable
from app.core.text import sha256
from app.database.session import Database
from app.models.tables import PolicyVersion, now
from app.policies.schema import PolicyDocument


class ActivePolicy(BaseModel):
    version: int
    document: PolicyDocument


def _checksum(document: dict[str, object]) -> str:
    return sha256(json.dumps(document, sort_keys=True, separators=(",", ":")))


class PolicyService:
    def __init__(self, db: Database) -> None:
        self._db = db

    def active(self, tenant_id: str) -> ActivePolicy:
        try:
            with self._db.session() as session:
                row = session.scalar(
                    select(PolicyVersion).where(
                        PolicyVersion.tenant_id == tenant_id, PolicyVersion.active.is_(True)
                    )
                )
        except SQLAlchemyError as error:
            raise SecurityUnavailable("The policy store is unavailable") from error
        if row is None:
            raise SecurityUnavailable("No active security policy")
        if row.checksum != _checksum(row.document):
            raise SecurityUnavailable("The active security policy failed its integrity check")
        try:
            document = PolicyDocument.model_validate(row.document)
        except ValidationError as error:
            raise SecurityUnavailable("The active security policy is invalid") from error
        return ActivePolicy(version=row.version, document=document)

    def versions(self, tenant_id: str) -> list[PolicyVersion]:
        with self._db.session() as session:
            return list(
                session.scalars(
                    select(PolicyVersion)
                    .where(PolicyVersion.tenant_id == tenant_id)
                    .order_by(PolicyVersion.version.desc())
                ).all()
            )

    def get(self, tenant_id: str, version: int) -> PolicyDocument:
        with self._db.session() as session:
            row = session.scalar(
                select(PolicyVersion).where(
                    PolicyVersion.tenant_id == tenant_id, PolicyVersion.version == version
                )
            )
        if row is None:
            raise NotFound(f"Policy version {version} not found")
        return PolicyDocument.model_validate(row.document)

    def create(self, tenant_id: str, document: PolicyDocument, user_id: str, note: str) -> int:
        """Store a new inactive version and return its number."""
        body = document.model_dump(mode="json")
        try:
            with self._db.session() as session:
                latest = session.scalar(
                    select(func.max(PolicyVersion.version)).where(
                        PolicyVersion.tenant_id == tenant_id
                    )
                )
                version = (latest or 0) + 1
                session.add(
                    PolicyVersion(
                        tenant_id=tenant_id,
                        version=version,
                        document=body,
                        checksum=_checksum(body),
                        note=note,
                        created_by=user_id,
                    )
                )
        except IntegrityError as error:
            raise Conflict("Another version was saved at the same time. Try again.") from error
        return version

    def activate(self, tenant_id: str, version: int) -> None:
        with self._db.session() as session:
            target = session.scalar(
                select(PolicyVersion)
                .where(PolicyVersion.tenant_id == tenant_id, PolicyVersion.version == version)
                .with_for_update()
            )
            if target is None:
                raise NotFound(f"Policy version {version} not found")
            # Older versions may predate a tightened floor, so validate again.
            try:
                PolicyDocument.model_validate(target.document)
            except ValidationError as error:
                raise Conflict(f"Version {version} no longer passes validation") from error
            session.execute(
                update(PolicyVersion)
                .where(PolicyVersion.tenant_id == tenant_id)
                .values(active=False)
            )
            target.active = True
            target.activated_at = now()

    def rollback(self, tenant_id: str) -> int:
        """Reactivate the version that was active before the current one."""
        with self._db.session() as session:
            previous = session.scalar(
                select(PolicyVersion.version)
                .where(
                    PolicyVersion.tenant_id == tenant_id,
                    PolicyVersion.active.is_(False),
                    PolicyVersion.activated_at.is_not(None),
                )
                .order_by(PolicyVersion.activated_at.desc())
                .limit(1)
            )
        if previous is None:
            raise Conflict("There is no earlier active version")
        self.activate(tenant_id, previous)
        return previous
