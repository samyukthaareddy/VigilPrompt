"""Human approval for high-risk actions.

An approval covers one exact action (caller, tool and arguments), works once, and expires. It
satisfies the approval requirement only. Every other check runs again when the action is retried.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, update

from app.core.errors import Conflict, Forbidden, NotFound
from app.core.types import Principal, RiskLevel
from app.database.session import Database
from app.dlp.masking import mask_text, mask_value
from app.models.tables import Approval, now
from app.tools.registry import Action

APPROVER_ROLES = ("admin", "approver")


class ApprovalService:
    def __init__(self, db: Database, ttl_minutes: int) -> None:
        self._db = db
        self._ttl = timedelta(minutes=ttl_minutes)

    def request(
        self,
        principal: Principal,
        *,
        request_id: str,
        action: Action,
        digest: str,
        original_request: str,
        reasons: list[str],
        risk: RiskLevel,
    ) -> str:
        """Open a pending approval, or return the one already open for this exact action."""
        with self._db.session() as session:
            existing = session.scalar(
                select(Approval.id).where(
                    Approval.tenant_id == principal.tenant_id,
                    Approval.action_hash == digest,
                    Approval.status == "pending",
                    Approval.expires_at > now(),
                )
            )
            if existing:
                return existing
            row = Approval(
                tenant_id=principal.tenant_id,
                requested_by=principal.user_id,
                request_id=request_id,
                tool=action.tool,
                action_hash=digest,
                masked_arguments=mask_value(action.arguments),
                masked_request=mask_text(original_request, 1000),
                reasons=reasons,
                risk=risk.value,
                expires_at=now() + self._ttl,
            )
            session.add(row)
            session.flush()
            return row.id

    def decide(self, principal: Principal, approval_id: str, *, approve: bool, note: str) -> str:
        if not principal.has_role(*APPROVER_ROLES):
            raise Forbidden("You are not allowed to decide approvals")
        with self._db.session() as session:
            row = session.scalar(
                select(Approval).where(
                    Approval.id == approval_id, Approval.tenant_id == principal.tenant_id
                )
            )
            if row is None:
                raise NotFound("Approval not found")
            if row.requested_by == principal.user_id:
                raise Forbidden("You cannot decide your own request")
            status = "approved" if approve else "rejected"
            # Conditional update, so two approvers cannot both decide.
            changed = session.execute(
                update(Approval)
                .where(
                    Approval.id == approval_id,
                    Approval.status == "pending",
                    Approval.expires_at > now(),
                )
                .values(
                    status=status,
                    decided_by=principal.user_id,
                    decided_at=now(),
                    decision_note=mask_text(note, 480),
                )
                .execution_options(synchronize_session=False)
                .returning(Approval.id)
            ).all()
            if not changed:
                raise Conflict("This request was already decided or has expired")
        return status

    def is_approved(self, principal: Principal, approval_id: str, digest: str) -> bool:
        with self._db.session() as session:
            return (
                session.scalar(
                    select(Approval.id).where(
                        Approval.id == approval_id,
                        Approval.tenant_id == principal.tenant_id,
                        Approval.requested_by == principal.user_id,
                        Approval.action_hash == digest,
                        Approval.status == "approved",
                        Approval.expires_at > now(),
                    )
                )
                is not None
            )

    def consume(self, principal: Principal, approval_id: str, digest: str) -> bool:
        """Spend an approval. Atomic, so a replay or a race succeeds at most once."""
        with self._db.session() as session:
            spent = session.execute(
                update(Approval)
                .where(
                    Approval.id == approval_id,
                    Approval.tenant_id == principal.tenant_id,
                    Approval.requested_by == principal.user_id,
                    Approval.action_hash == digest,
                    Approval.status == "approved",
                    Approval.expires_at > now(),
                )
                .values(status="consumed")
                .execution_options(synchronize_session=False)
                .returning(Approval.id)
            ).all()
            return len(spent) == 1

    def list_for(self, principal: Principal, status: str | None = None) -> list[Approval]:
        """Approvers see the whole tenant. Everyone else sees their own requests."""
        query = select(Approval).where(Approval.tenant_id == principal.tenant_id)
        if not principal.has_role(*APPROVER_ROLES, "analyst"):
            query = query.where(Approval.requested_by == principal.user_id)
        if status:
            query = query.where(Approval.status == status)
        with self._db.session() as session:
            return list(
                session.scalars(query.order_by(Approval.created_at.desc()).limit(200)).all()
            )
