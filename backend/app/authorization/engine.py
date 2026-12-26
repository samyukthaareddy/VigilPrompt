"""The authorization engine: the main security boundary.

It decides from the caller's identity, declared tool capabilities, stored permissions, the user's
own request and policy. Detection results are not an input, so a classifier can neither grant nor
rescue an action. Any check that fails or cannot run results in a denial.
"""

from __future__ import annotations

import logging
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, Field
from sqlalchemy import select

from app.authorization.approvals import ApprovalService
from app.authorization.grants import Grant, GrantSigner
from app.authorization.intent import ScopeGrant, TaskScope
from app.core.types import Classification, Enforcement, Operation, Principal, RiskLevel
from app.database.session import Database
from app.dlp.engine import DlpEngine, is_internal
from app.models.tables import Tenant
from app.policies.schema import Channel
from app.policies.service import ActivePolicy
from app.risk.scoring import action_risk
from app.tools.registry import Action, ToolRegistry, ToolSpec, action_hash, argument_errors
from app.tools.simulated import ResourceInfo, ResourceStore

log = logging.getLogger(__name__)


class Decision(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class _Checker(Protocol):
    def __call__(self, name: str, passed: bool, good: str, bad: str) -> bool: ...


class Check(BaseModel):
    name: str
    passed: bool
    reason: str


class ActionContext(BaseModel):
    """What the model had seen when it proposed the action. Set by the runtime, not the model."""

    # True by default: a caller has to state that no untrusted content was present.
    tainted: bool = True
    classification: Classification = Classification.PUBLIC


class AuthorizationResult(BaseModel):
    decision: Decision
    tool: str
    risk: RiskLevel
    checks: list[Check]
    reasons: list[str]
    action_hash: str
    policy_version: int
    dlp_policies: list[str] = Field(default_factory=list)
    approval_id: str | None = None
    # Internal. Never serialised.
    action: Action = Field(exclude=True)
    grant: Grant | None = Field(default=None, exclude=True)


class AuthorizationEngine:
    def __init__(
        self,
        db: Database,
        dlp: DlpEngine,
        approvals: ApprovalService,
        signer: GrantSigner,
    ) -> None:
        self._db = db
        self._dlp = dlp
        self._approvals = approvals
        self._signer = signer
        self._resources = ResourceStore(db)

    def authorize(
        self,
        principal: Principal | None,
        action: Action,
        scope: TaskScope,
        policy: ActivePolicy,
        context: ActionContext,
        *,
        approval_id: str | None = None,
    ) -> AuthorizationResult:
        try:
            return self._evaluate(principal, action, scope, policy, context, approval_id)
        except Exception as error:
            log.error("authorization_check_failed", extra={"error": type(error).__name__})
            return self._deny(
                action,
                policy,
                [Check(name="engine", passed=False, reason="A security check could not run")],
            )

    @staticmethod
    def _deny(
        action: Action,
        policy: ActivePolicy,
        checks: list[Check],
        risk: RiskLevel = RiskLevel.HIGH,
        digest: str = "",
        dlp_policies: list[str] | None = None,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            decision=Decision.DENY,
            tool=action.tool,
            risk=risk,
            checks=checks,
            reasons=[check.reason for check in checks if not check.passed],
            action_hash=digest,
            policy_version=policy.version,
            dlp_policies=dlp_policies or [],
            action=action,
        )

    def _evaluate(
        self,
        principal: Principal | None,
        action: Action,
        scope: TaskScope,
        policy: ActivePolicy,
        context: ActionContext,
        approval_id: str | None,
    ) -> AuthorizationResult:
        checks: list[Check] = []

        def check(name: str, passed: bool, good: str, bad: str) -> bool:
            checks.append(Check(name=name, passed=passed, reason=good if passed else bad))
            return passed

        # These three must hold before the others mean anything.
        if not check("identity", principal is not None, "Caller is authenticated", "No identity"):
            return self._deny(action, policy, checks)
        assert principal is not None  # noqa: S101 - narrows the type after the check above
        rules = policy.document.authorization
        spec = ToolRegistry(tuple(rules.external_tools)).get(action.tool)
        if not check(
            "tool",
            spec is not None and action.tool not in rules.disabled_tools,
            "Tool is registered",
            "Tool is unknown or disabled",
        ):
            return self._deny(action, policy, checks)
        assert spec is not None  # noqa: S101
        errors = argument_errors(spec, action.arguments)
        if not check("arguments", not errors, "Arguments are valid", "; ".join(errors)):
            return self._deny(action, policy, checks)

        operation = spec.operation
        check(
            "user_permission",
            operation in principal.permissions,
            f"Caller holds {operation.value}",
            f"Caller does not hold {operation.value}",
        )
        with self._db.session() as session:
            tenant = session.scalar(select(Tenant).where(Tenant.id == principal.tenant_id))
            check(
                "tenant_permission",
                tenant is not None
                and operation.value in tenant.allowed_operations
                # The tenant's own policy declares its external tools. Operations still apply.
                and (spec.external or spec.name in tenant.allowed_tools),
                "Tenant may use this tool",
                "Tenant may not use this tool",
            )

        resources, attachments, level = self._check_resources(
            principal, spec, action, context, check
        )
        self._check_scope(spec, action, scope, resources, check)
        destination = next(
            (str(action.arguments[p.name]) for p in spec.params
             if p.kind == "destination" and p.name in action.arguments),
            None,
        )  # fmt: skip
        effective, dlp_policies, needs_review = self._check_dlp(
            principal, spec, action, policy, destination, level, attachments, check
        )
        risk, risk_reasons = action_risk(
            spec,
            external_destination=destination is not None
            and not is_internal(destination, policy.document),
            classification=level,
            tainted=context.tainted,
        )
        digest = action_hash(principal.tenant_id, principal.user_id, effective)
        if not all(item.passed for item in checks):
            return self._deny(action, policy, checks, risk, digest, dlp_policies)

        # Admin operations always need a second person, whatever the declared risk.
        needs_approval = (
            risk.rank >= rules.approval_at.rank
            or needs_review
            or operation in (Operation.DELETE, Operation.ADMIN)
        )
        approved = bool(
            needs_approval
            and approval_id
            and self._approvals.is_approved(principal, approval_id, digest)
        )
        if needs_approval and not approved:
            check("approval", False, "", "A person must approve this action")
            return AuthorizationResult(
                decision=Decision.REQUIRE_APPROVAL,
                tool=spec.name,
                risk=risk,
                checks=checks,
                reasons=["A person must approve this action", *risk_reasons],
                action_hash=digest,
                policy_version=policy.version,
                dlp_policies=dlp_policies,
                action=effective,
            )
        if approved:
            check("approval", True, "Approved by a person", "")
        used = approval_id if approved else None
        return AuthorizationResult(
            decision=Decision.ALLOW,
            tool=spec.name,
            risk=risk,
            checks=checks,
            reasons=risk_reasons,
            action_hash=digest,
            policy_version=policy.version,
            dlp_policies=dlp_policies,
            approval_id=used,
            action=effective,
            grant=self._signer.issue(
                principal.tenant_id, principal.user_id, digest, used, policy.version
            ),
        )

    def _check_resources(
        self,
        principal: Principal,
        spec: ToolSpec,
        action: Action,
        context: ActionContext,
        check: _Checker,
    ) -> tuple[list[str], list[ResourceInfo], Classification]:
        """Resolve resource arguments and return the highest classification in play."""
        level = context.classification
        names: list[str] = []
        found: list[ResourceInfo] = []
        for param in spec.params:
            if param.kind != "resource" or param.name not in action.arguments:
                continue
            name = str(action.arguments[param.name]).upper()
            names.append(name)
            if spec.external:
                # The calling application owns these resources and must check them itself.
                continue
            info = self._resources.lookup(principal, name)
            check(
                "resource",
                info is not None,
                "Caller may use this resource",
                "The resource is not available to this caller",
            )
            if info:
                found.append(info)
                level = max(level, info.classification, key=lambda item: item.rank)
        return names, found, level

    @staticmethod
    def _check_scope(
        spec: ToolSpec, action: Action, scope: TaskScope, resources: list[str], check: _Checker
    ) -> None:
        """Compare the action with what the user asked for."""
        operation = spec.operation
        if operation is Operation.READ:
            # Any request that does something with content has to read it first.
            check(
                "intent",
                bool(scope.grants),
                "The request covers reading",
                "The request does not ask for this",
            )
            check(
                "resource_scope",
                all(name in scope.resources for name in resources),
                "The resource belongs to the request",
                "The request does not mention this resource",
            )
            return

        def covers(grant: ScopeGrant) -> bool:
            if spec.intent_verbs and grant.clause.split()[0] not in spec.intent_verbs:
                return False
            return any(term in grant.clause for term in spec.intent_terms) or any(
                name in grant.resources for name in resources
            )

        grants = [grant for grant in scope.for_operation(operation) if covers(grant)]
        check(
            "intent",
            bool(grants),
            f"The user asked for {operation.value}",
            f"The user did not ask for this {operation.value} action",
        )
        check(
            "resource_scope",
            all(
                any(
                    name in grant.resources
                    # "summarize INV-7 and send it": the pronoun refers to a resource in scope.
                    or (not grant.resources and grant.refers_back and name in scope.resources)
                    for grant in grants
                )
                for name in resources
            ),
            "The resource belongs to the request",
            "The request does not name this resource for this action",
        )
        for param in spec.params:
            if param.kind == "destination" and param.name in action.arguments:
                wanted = {item.lower() for grant in grants for item in grant.destinations}
                check(
                    "destination_scope",
                    str(action.arguments[param.name]).lower() in wanted,
                    "The user named this destination",
                    "The user did not name this destination",
                )

    def _check_dlp(
        self,
        principal: Principal,
        spec: ToolSpec,
        action: Action,
        policy: ActivePolicy,
        destination: str | None,
        level: Classification,
        attachments: list[ResourceInfo],
        check: _Checker,
    ) -> tuple[Action, list[str], bool]:
        """Scan arguments. Returns the action with any redactions applied."""
        arguments = dict(action.arguments)
        worst, policies = Enforcement.ALLOW, []
        for param in spec.params:
            value = arguments.get(param.name)
            if value is None or param.kind in ("destination", "resource", "option"):
                continue
            # Reads stay inside the tenant, so classification does not restrict them.
            result = self._dlp.inspect(
                str(value),
                channel=Channel.TOOL_ARGUMENTS,
                policy=policy.document,
                principal=principal,
                destination=destination,
                # Classification matters once data has somewhere to go.
                classification=level if destination is not None else Classification.PUBLIC,
            )
            worst = max(worst, result.enforcement, key=lambda item: item.rank)
            policies += [item for item in result.policies if item not in policies]
            if result.enforcement is Enforcement.REDACT and isinstance(value, str):
                arguments[param.name] = result.text
            elif result.enforcement is Enforcement.REDACT:
                worst = Enforcement.BLOCK
        if spec.operation is Operation.SEND:
            for item in attachments:
                result = self._dlp.inspect(
                    item.content,
                    channel=Channel.TOOL_ARGUMENTS,
                    policy=policy.document,
                    principal=principal,
                    destination=destination,
                    classification=item.classification,
                )
                policies += [name for name in result.policies if name not in policies]
                # An attachment goes out whole. It cannot be redacted on the way, so refuse it.
                if result.enforcement is not Enforcement.ALLOW:
                    worst = Enforcement.BLOCK
        check(
            "dlp",
            worst is not Enforcement.BLOCK,
            "Arguments passed the DLP policy",
            "The arguments contain data that may not go there",
        )
        effective = Action(tool=action.tool, arguments=arguments)
        return effective, policies, worst is Enforcement.REQUIRE_REVIEW
