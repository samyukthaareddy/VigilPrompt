"""Audit records and analyst events.

Audit records are hash-chained and append-only. If one cannot be written the caller gets an
error, and the action it describes does not run.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError

from app.core.errors import NotFound, SecurityUnavailable
from app.core.types import Enforcement, Finding, Principal, RiskLevel
from app.database.session import Database
from app.dlp.masking import mask_text, mask_value
from app.models.tables import AuditRecord, SecurityEvent, Tenant, now

GENESIS = "0" * 64


class RequestContext(BaseModel):
    request_id: str
    correlation_id: str


class ChainStatus(BaseModel):
    valid: bool
    checked: int
    # Position of the first record that does not verify.
    broken_at: int | None = None


class AuditService:
    def __init__(self, db: Database, secret: str, retention_days: int) -> None:
        self._db = db
        self._key = secret.encode()
        self._retention = timedelta(days=retention_days)
        self._lock = threading.Lock()

    def _digest(self, row: AuditRecord) -> str:
        payload = [
            row.previous_hash,
            row.tenant_id,
            row.position,
            row.request_id,
            row.user_id,
            row.event,
            row.enforcement,
            row.policy_version,
            row.evidence,
            row.detail,
            row.approval_id,
            row.created_at.astimezone(UTC).isoformat(),
        ]
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()

    def record(
        self,
        principal: Principal,
        context: RequestContext,
        event: str,
        enforcement: str,
        policy_version: int,
        *,
        evidence: list[str] | None = None,
        detail: dict[str, Any] | None = None,
        approval_id: str | None = None,
    ) -> str:
        """Append one record and return its id. Raises if it could not be stored."""
        try:
            with self._lock, self._db.session() as session:
                # Serialises writers in other processes on PostgreSQL. SQLite has one writer.
                session.scalar(
                    select(Tenant.id).where(Tenant.id == principal.tenant_id).with_for_update()
                )
                last = session.scalar(
                    select(AuditRecord)
                    .where(AuditRecord.tenant_id == principal.tenant_id)
                    .order_by(AuditRecord.position.desc())
                    .limit(1)
                )
                row = AuditRecord(
                    tenant_id=principal.tenant_id,
                    position=last.position + 1 if last else 1,
                    request_id=context.request_id,
                    user_id=principal.user_id,
                    event=event,
                    enforcement=enforcement,
                    policy_version=policy_version,
                    evidence=evidence or [],
                    detail=mask_value(detail or {}),
                    approval_id=approval_id,
                    created_at=datetime.now(UTC),
                    previous_hash=last.record_hash if last else GENESIS,
                    record_hash="",
                )
                row.record_hash = self._digest(row)
                session.add(row)
                session.flush()
                return row.id
        except SQLAlchemyError as error:
            raise SecurityUnavailable("The audit log is unavailable") from error

    def verify(self, tenant_id: str) -> ChainStatus:
        """Recompute the chain. Detects edits, gaps and reordering, but not a removed tail."""
        previous, expected = GENESIS, 1
        with self._db.session() as session:
            rows = session.scalars(
                select(AuditRecord)
                .where(AuditRecord.tenant_id == tenant_id)
                .order_by(AuditRecord.position)
                .execution_options(yield_per=500)
            )
            for row in rows:
                if (
                    row.position != expected
                    or row.previous_hash != previous
                    or not hmac.compare_digest(row.record_hash, self._digest(row))
                ):
                    return ChainStatus(valid=False, checked=expected - 1, broken_at=expected)
                previous, expected = row.record_hash, expected + 1
        return ChainStatus(valid=True, checked=expected - 1)

    def list_records(
        self, tenant_id: str, *, limit: int = 100, before: int | None = None
    ) -> list[AuditRecord]:
        query = select(AuditRecord).where(AuditRecord.tenant_id == tenant_id)
        if before is not None:
            query = query.where(AuditRecord.position < before)
        with self._db.session() as session:
            return list(
                session.scalars(query.order_by(AuditRecord.position.desc()).limit(limit)).all()
            )

    # --- Analyst events -------------------------------------------------------------------

    def event(
        self,
        principal: Principal,
        context: RequestContext,
        *,
        event_type: str,
        channel: str,
        enforcement: Enforcement | str,
        risk: RiskLevel,
        policy_version: int,
        source: str = "",
        text: str = "",
        categories: list[str] | None = None,
        findings: list[Finding] | None = None,
        detail: dict[str, Any] | None = None,
    ) -> str:
        """Store a masked working copy for analysts. It expires after the retention period."""
        row = SecurityEvent(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
            event_type=event_type,
            channel=channel,
            source=source,
            categories=categories or [],
            risk=risk.value,
            enforcement=str(enforcement),
            policy_version=policy_version,
            masked_text=mask_text(text, 4000),
            findings=[finding.model_dump(mode="json") for finding in findings or []],
            detail=mask_value(detail or {}),
            expires_at=now() + self._retention,
        )
        try:
            with self._db.session() as session:
                session.add(row)
                session.flush()
                return row.id
        except SQLAlchemyError as error:
            raise SecurityUnavailable("The event store is unavailable") from error

    def list_events(
        self,
        tenant_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        event_type: str | None = None,
        risk: str | None = None,
        enforcement: str | None = None,
        source: str | None = None,
        request_id: str | None = None,
    ) -> tuple[list[SecurityEvent], int]:
        query = select(SecurityEvent).where(
            SecurityEvent.tenant_id == tenant_id, SecurityEvent.expires_at > now()
        )
        filters = {
            SecurityEvent.event_type: event_type,
            SecurityEvent.risk: risk,
            SecurityEvent.enforcement: enforcement,
            SecurityEvent.source: source,
            SecurityEvent.request_id: request_id,
        }
        for column, value in filters.items():
            if value:
                query = query.where(column == value)
        with self._db.session() as session:
            total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
            rows = session.scalars(
                query.order_by(SecurityEvent.created_at.desc()).limit(limit).offset(offset)
            ).all()
            return list(rows), total

    def review_event(self, tenant_id: str, event_id: str, verdict: str) -> None:
        with self._db.session() as session:
            row = session.scalar(
                select(SecurityEvent).where(
                    SecurityEvent.id == event_id, SecurityEvent.tenant_id == tenant_id
                )
            )
            if row is None:
                raise NotFound("Event not found")
            row.review = verdict

    def purge_expired_events(self) -> int:
        with self._db.session() as session:
            expired = SecurityEvent.expires_at <= now()
            count = session.scalar(select(func.count()).select_from(SecurityEvent).where(expired))
            session.execute(delete(SecurityEvent).where(expired))
            return count or 0
