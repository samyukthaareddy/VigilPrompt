"""Signed, single-use permission to execute one action.

The executor accepts nothing else, so code that skips the authorization engine has no way to run
a tool.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Grant:
    tenant_id: str
    user_id: str
    action_hash: str
    approval_id: str | None
    policy_version: int
    expires_at: float
    nonce: str
    signature: str


class GrantSigner:
    _LIFETIME = 60.0

    def __init__(self) -> None:
        # Grants never leave the process, so a fresh key per process is enough.
        self._key = secrets.token_bytes(32)
        self._spent: dict[str, float] = {}
        self._lock = threading.Lock()

    def _sign(self, *parts: object) -> str:
        body = "\x1f".join(str(part) for part in parts)
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def issue(
        self,
        tenant_id: str,
        user_id: str,
        action_hash: str,
        approval_id: str | None,
        policy_version: int,
    ) -> Grant:
        expires_at, nonce = time.time() + self._LIFETIME, secrets.token_hex(16)
        fields = (tenant_id, user_id, action_hash, approval_id, policy_version, expires_at, nonce)
        return Grant(*fields, signature=self._sign(*fields))

    def redeem(self, grant: Grant, tenant_id: str, user_id: str, action_hash: str) -> bool:
        """Check a grant against the action about to run, and mark it as used."""
        expected = self._sign(
            tenant_id,
            user_id,
            action_hash,
            grant.approval_id,
            grant.policy_version,
            grant.expires_at,
            grant.nonce,
        )
        if not hmac.compare_digest(expected, grant.signature):
            return False
        current = time.time()
        with self._lock:
            self._spent = {n: t for n, t in self._spent.items() if t > current}
            if grant.expires_at <= current or grant.nonce in self._spent:
                return False
            self._spent[grant.nonce] = grant.expires_at
        return True
