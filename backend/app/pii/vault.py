"""Tokenization, with an optional encrypted mapping back to the original value."""

from __future__ import annotations

import re
from datetime import timedelta

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select

from app.core.errors import Forbidden
from app.core.text import fingerprint
from app.core.types import Principal
from app.database.session import Database
from app.models.tables import VaultEntry, now

TOKEN = re.compile(r"<[A-Z][A-Z0-9_]+:[0-9a-f]{16}>")


class TokenVault:
    def __init__(self, db: Database, secret: str, vault_key: str | None) -> None:
        self._db = db
        self._secret = secret
        self._fernet = Fernet(vault_key) if vault_key else None

    @property
    def reversible(self) -> bool:
        return self._fernet is not None

    def tokenize(
        self, tenant_id: str, entity: str, value: str, *, reversible: bool, ttl_hours: int
    ) -> str:
        """Return a stable token. The tenant is part of the hash, so tokens never correlate."""
        token = f"<{entity}:{fingerprint(f'{tenant_id}|{entity}|{value}', self._secret)}>"
        if reversible and self._fernet:
            ciphertext = self._fernet.encrypt(value.encode()).decode()
            expires = now() + timedelta(hours=ttl_hours)
            with self._db.session() as session:
                entry = session.scalar(
                    select(VaultEntry).where(
                        VaultEntry.tenant_id == tenant_id, VaultEntry.token == token
                    )
                )
                if entry:
                    entry.expires_at = expires
                else:
                    session.add(
                        VaultEntry(
                            tenant_id=tenant_id,
                            token=token,
                            entity_type=entity,
                            ciphertext=ciphertext,
                            expires_at=expires,
                        )
                    )
        return token

    def reveal(self, principal: Principal, text: str) -> tuple[str, int]:
        """Replace this tenant's live tokens with their values. Administrators only."""
        if not principal.has_role("admin"):
            raise Forbidden("Only an administrator can reverse tokens")
        if not self._fernet:
            raise Forbidden("Reversible tokenization is not configured")
        fernet, count = self._fernet, 0
        with self._db.session() as session:
            rows = session.scalars(
                select(VaultEntry).where(
                    VaultEntry.tenant_id == principal.tenant_id,
                    VaultEntry.token.in_(set(TOKEN.findall(text))),
                    VaultEntry.expires_at > now(),
                )
            ).all()
        values: dict[str, str] = {}
        for row in rows:
            try:
                values[row.token] = fernet.decrypt(row.ciphertext.encode()).decode()
            except InvalidToken:
                continue

        def restore(match: re.Match[str]) -> str:
            nonlocal count
            if match.group() in values:
                count += 1
            return values.get(match.group(), match.group())

        return TOKEN.sub(restore, text), count

    def purge_expired(self) -> None:
        with self._db.session() as session:
            session.execute(delete(VaultEntry).where(VaultEntry.expires_at <= now()))
