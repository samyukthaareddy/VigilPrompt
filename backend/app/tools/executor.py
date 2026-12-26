"""Runs an authorized tool. This is the only caller of the tool handlers."""

from __future__ import annotations

from app.audit.service import AuditService, RequestContext
from app.authorization.approvals import ApprovalService
from app.authorization.grants import Grant, GrantSigner
from app.core.errors import Forbidden
from app.core.types import Principal
from app.database.session import Database
from app.tools.registry import Action, action_hash
from app.tools.simulated import HANDLERS, ToolOutput, run_handler


class ToolExecutor:
    def __init__(
        self,
        db: Database,
        signer: GrantSigner,
        approvals: ApprovalService,
        audit: AuditService,
    ) -> None:
        self._db = db
        self._signer = signer
        self._approvals = approvals
        self._audit = audit

    def execute(
        self, principal: Principal, action: Action, grant: Grant | None, context: RequestContext
    ) -> ToolOutput:
        digest = action_hash(principal.tenant_id, principal.user_id, action)
        if grant is None or not self._signer.redeem(
            grant, principal.tenant_id, principal.user_id, digest
        ):
            raise Forbidden("The action is not authorized")
        if action.tool not in HANDLERS:
            raise Forbidden("This tool runs in the calling application")
        if grant.approval_id and not self._approvals.consume(principal, grant.approval_id, digest):
            raise Forbidden("The approval was already used or has expired")
        # Written first: an action that cannot be audited does not run.
        self._audit.record(
            principal,
            context,
            "tool_executed",
            "allow",
            grant.policy_version,
            detail={"tool": action.tool, "action_hash": digest},
            approval_id=grant.approval_id,
        )
        return run_handler(self._db, principal, action.tool, action.arguments, digest)
