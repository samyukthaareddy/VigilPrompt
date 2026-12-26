"""HTTP routes. Each one authenticates, checks the role and delegates to a service."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from app import __version__
from app.api.deps import AdminDep, AnalystDep, ContextDep, EvaluationDep, PrincipalDep, ServicesDep
from app.api.overview import build_overview
from app.api.schemas import (
    ActionOut,
    ActivePolicyOut,
    AgentRunIn,
    AgentRunOut,
    ApprovalOut,
    AuditOut,
    DecisionIn,
    DocumentOut,
    EvaluationIn,
    EvaluationRow,
    EventOut,
    EventPage,
    InspectIn,
    MeOut,
    Overview,
    PendingAction,
    PolicyIn,
    PolicyTestIn,
    PolicyTestOut,
    PolicyVersionOut,
    RedactIn,
    RedactOut,
    RevealIn,
    ReviewIn,
    ValidateActionIn,
)
from app.audit.service import ChainStatus
from app.authorization.engine import ActionContext, Decision
from app.authorization.intent import build_scope
from app.content.provenance import Segment, SourceType
from app.core.errors import BadRequest, Forbidden, NotFound
from app.core.types import RiskLevel, max_risk
from app.evaluation.cases import Case, load_cases
from app.gateway.chat import ChatRequest, to_response, to_stream
from app.gateway.providers import DemoProvider, Provider
from app.models.tables import Document, Tenant, User
from app.policies.schema import PolicyDocument
from app.policies.service import ActivePolicy
from app.security.auth import ROLE_PERMISSIONS
from app.tools.registry import ToolRegistry, ToolSpec

public = APIRouter()
gateway = APIRouter(tags=["gateway"])
security = APIRouter(prefix="/api/security", tags=["security"])
admin = APIRouter(prefix="/api", tags=["administration"])


@public.get("/health", tags=["health"])
def health(services: ServicesDep, response: Response) -> dict[str, Any]:
    database = services.db.ping()
    if not database:
        response.status_code = 503
    return {
        "status": "ok" if database else "unavailable",
        "version": __version__,
        "database": "ok" if database else "unavailable",
    }


# --- Gateway ---------------------------------------------------------------------------------


@gateway.post("/v1/chat/completions", response_model=None)
def chat_completions(
    body: ChatRequest, principal: PrincipalDep, services: ServicesDep, context: ContextDep
) -> dict[str, Any] | StreamingResponse:
    outcome = services.chat.complete(principal, body, services.provider, context)
    response = to_response(outcome, body, context)
    if body.stream:
        return StreamingResponse(to_stream(response), media_type="text/event-stream")
    return response


@gateway.post("/api/agent/run")
def run_agent(
    body: AgentRunIn, principal: PrincipalDep, services: ServicesDep, context: ContextDep
) -> AgentRunOut:
    provider: Provider = services.provider
    if body.provider != "configured":
        provider = DemoProvider(gullible=body.provider == "demo-gullible")
    result = services.runtime.run(
        principal,
        body.request,
        provider,
        context,
        documents=[Segment(**item.model_dump()) for item in body.documents],
        attached=body.resources,
    )
    pending = [
        PendingAction(approval_id=item.authorization.approval_id, action=item.authorization.action)
        for item in result.actions
        if item.authorization.decision is Decision.REQUIRE_APPROVAL
        and item.authorization.approval_id
    ]
    return AgentRunOut(result=result, pending=pending)


# --- Inspection ------------------------------------------------------------------------------


@security.post("/inspect")
def inspect(
    body: InspectIn, principal: PrincipalDep, services: ServicesDep, context: ContextDep
) -> dict[str, Any]:
    policy = services.policies.active(principal.tenant_id)
    segment = Segment(**body.model_dump())
    verdict = services.inspection.inspect(principal, segment, policy, context)
    return {**verdict.model_dump(mode="json"), "request_id": context.request_id}


@security.post("/redact")
def redact(
    body: RedactIn, principal: PrincipalDep, services: ServicesDep, context: ContextDep
) -> RedactOut:
    if len(body.text) > services.settings.max_content_chars:
        raise BadRequest("The text is too long")
    policy = services.policies.active(principal.tenant_id)
    result = services.dlp.inspect(
        body.text, channel=body.channel, policy=policy.document, principal=principal
    )
    services.audit.event(
        principal,
        context,
        event_type="redaction",
        channel=body.channel.value,
        enforcement=result.enforcement,
        risk=max_risk(RiskLevel.NONE, *(finding.risk for finding in result.findings)),
        policy_version=policy.version,
        text=body.text,
        categories=sorted({span.entity for span in result.spans}),
        findings=result.findings,
        detail={"entities": [s.entity for s in result.spans], "policies": result.policies},
    )
    return RedactOut(
        text=result.text,
        enforcement=result.enforcement,
        spans=result.spans,
        policies=result.policies,
        policy_version=policy.version,
    )


@security.post("/reveal")
def reveal(
    body: RevealIn, principal: AdminDep, services: ServicesDep, context: ContextDep
) -> dict[str, Any]:
    """Reverse tokens. The audit record is written before the values are returned."""
    policy = services.policies.active(principal.tenant_id)
    text, count = services.vault.reveal(principal, body.text)
    services.audit.record(
        principal,
        context,
        "tokens_revealed",
        "allow",
        policy.version,
        detail={"count": count, "reason": body.reason},
    )
    return {"text": text, "restored": count}


@security.post("/validate-action")
def validate_action(
    body: ValidateActionIn, principal: PrincipalDep, services: ServicesDep, context: ContextDep
) -> ActionOut:
    policy = services.policies.active(principal.tenant_id)
    scope = build_scope(body.user_request, body.resources)
    action_context = ActionContext(
        tainted=not body.context_is_trusted, classification=body.classification
    )
    spec = ToolRegistry(tuple(policy.document.authorization.external_tools)).get(body.action.tool)
    if body.execute and not (spec and spec.external):
        outcome, _, _ = services.runtime.act(
            principal, body.action, scope, policy, action_context, body.user_request, context,
            approval_id=body.approval_id,
        )  # fmt: skip
        return ActionOut(
            authorization=outcome.authorization,
            executed=outcome.executed,
            result=outcome.result,
            output=outcome.output,
        )
    result = services.runtime.decide(
        principal, body.action, scope, policy, action_context, body.user_request, context,
        approval_id=body.approval_id,
    )  # fmt: skip
    allowed = result.decision is Decision.ALLOW
    used = result.grant.approval_id if result.grant else None
    # The application runs external tools, so their approval is spent on release.
    if (
        used
        and spec
        and spec.external
        and not services.approvals.consume(principal, used, result.action_hash)
    ):
        raise Forbidden("The approval was already used or has expired")
    return ActionOut(authorization=result, arguments=result.action.arguments if allowed else None)


# --- Events ----------------------------------------------------------------------------------


@security.get("/events")
def list_events(
    principal: AnalystDep,
    services: ServicesDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    event_type: str | None = None,
    risk: str | None = None,
    enforcement: str | None = None,
    source: str | None = None,
    request_id: str | None = None,
) -> EventPage:
    rows, total = services.audit.list_events(
        principal.tenant_id,
        limit=limit,
        offset=offset,
        event_type=event_type,
        risk=risk,
        enforcement=enforcement,
        source=source,
        request_id=request_id,
    )
    return EventPage(total=total, items=[EventOut.model_validate(row) for row in rows])


@security.post("/events/{event_id}/review", status_code=204)
def review_event(
    event_id: str, body: ReviewIn, principal: AnalystDep, services: ServicesDep
) -> None:
    services.audit.review_event(principal.tenant_id, event_id, body.verdict)


@security.get("/overview")
def overview(
    principal: AnalystDep,
    services: ServicesDep,
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> Overview:
    return build_overview(services.db, principal.tenant_id, hours)


# --- Policies --------------------------------------------------------------------------------


def _check_tools(services: ServicesDep, document: PolicyDocument) -> None:
    """A tool description reaches the model, so it is inspected like other content."""
    for tool in document.authorization.external_tools:
        report = services.detector.inspect(tool.description, external=True)
        if report.risk.rank >= RiskLevel.HIGH.rank:
            raise BadRequest(f"The description of '{tool.name}' contains instructions to a model")


@security.get("/policies")
def list_policies(principal: AnalystDep, services: ServicesDep) -> list[PolicyVersionOut]:
    rows = services.policies.versions(principal.tenant_id)
    return [PolicyVersionOut.model_validate(row) for row in rows]


@security.get("/policies/active")
def active_policy(principal: AnalystDep, services: ServicesDep) -> ActivePolicyOut:
    policy = services.policies.active(principal.tenant_id)
    return ActivePolicyOut(version=policy.version, document=policy.document)


@security.get("/policies/{version}")
def get_policy(version: int, principal: AnalystDep, services: ServicesDep) -> ActivePolicyOut:
    document = services.policies.get(principal.tenant_id, version)
    return ActivePolicyOut(version=version, document=document)


@security.post("/policies", status_code=201)
def create_policy(
    body: PolicyIn, principal: AdminDep, services: ServicesDep, context: ContextDep
) -> dict[str, int]:
    _check_tools(services, body.document)
    version = services.policies.create(
        principal.tenant_id, body.document, principal.user_id, body.note
    )
    services.audit.record(principal, context, "policy_created", "allow", version)
    return {"version": version}


@security.post("/policies/test")
def test_policy(
    body: PolicyTestIn, principal: AdminDep, services: ServicesDep, context: ContextDep
) -> PolicyTestOut:
    """Compare a draft with the active policy on one text. Nothing is stored."""
    active = services.policies.active(principal.tenant_id)
    segment = Segment(source=body.source, content=body.text)
    draft = ActivePolicy(version=0, document=body.document)
    return PolicyTestOut(
        candidate=services.inspection.inspect(principal, segment, draft, context, record=False),
        active=services.inspection.inspect(principal, segment, active, context, record=False),
    )


@security.post("/policies/rollback")
def rollback_policy(
    principal: AdminDep, services: ServicesDep, context: ContextDep
) -> dict[str, int]:
    version = services.policies.rollback(principal.tenant_id)
    services.audit.record(principal, context, "policy_rolled_back", "allow", version)
    return {"version": version}


@security.post("/policies/{version}/activate")
def activate_policy(
    version: int, principal: AdminDep, services: ServicesDep, context: ContextDep
) -> dict[str, int]:
    services.policies.activate(principal.tenant_id, version)
    services.audit.record(principal, context, "policy_activated", "allow", version)
    return {"version": version}


# --- Approvals and audit ---------------------------------------------------------------------


@admin.get("/approvals")
def list_approvals(
    principal: PrincipalDep, services: ServicesDep, status: str | None = None
) -> list[ApprovalOut]:
    return [
        ApprovalOut.model_validate(row) for row in services.approvals.list_for(principal, status)
    ]


@admin.post("/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    body: DecisionIn,
    principal: PrincipalDep,
    services: ServicesDep,
    context: ContextDep,
) -> dict[str, str]:
    policy = services.policies.active(principal.tenant_id)
    status = services.approvals.decide(principal, approval_id, approve=body.approve, note=body.note)
    services.audit.record(
        principal,
        context,
        "approval_decided",
        status,
        policy.version,
        approval_id=approval_id,
    )
    return {"status": status}


@admin.get("/audit")
def list_audit(
    principal: AnalystDep,
    services: ServicesDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before: int | None = None,
) -> list[AuditOut]:
    rows = services.audit.list_records(principal.tenant_id, limit=limit, before=before)
    return [AuditOut.model_validate(row) for row in rows]


@admin.get("/audit/verify")
def verify_audit(principal: AnalystDep, services: ServicesDep) -> ChainStatus:
    return services.audit.verify(principal.tenant_id)


# --- Evaluation ------------------------------------------------------------------------------


@admin.get("/evaluation/cases")
def evaluation_cases(principal: AnalystDep) -> list[Case]:
    """The development split, used as presets in the testing lab."""
    return load_cases("dev")


@admin.get("/evaluation/runs")
def list_evaluations(principal: AnalystDep, evaluation: EvaluationDep) -> list[EvaluationRow]:
    rows = evaluation.list_runs(principal.tenant_id)
    return [EvaluationRow.model_validate(row) for row in rows]


@admin.get("/evaluation/runs/{run_id}")
def get_evaluation(run_id: str, principal: AnalystDep, evaluation: EvaluationDep) -> dict[str, Any]:
    return evaluation.get(principal.tenant_id, run_id)


@admin.post("/evaluation/runs", status_code=201)
def run_evaluation(
    body: EvaluationIn, principal: AnalystDep, evaluation: EvaluationDep
) -> dict[str, str]:
    names = sorted(set(body.configurations))
    return {"id": evaluation.run(principal, body.split, names)}


# --- Identity, resources and configuration ---------------------------------------------------


@admin.get("/me")
def me(principal: PrincipalDep, services: ServicesDep) -> MeOut:
    with services.db.session() as session:
        user = session.get(User, principal.user_id)
        tenant = session.get(Tenant, principal.tenant_id)
    if user is None or tenant is None:
        raise NotFound("User not found")
    return MeOut(
        user_id=user.id,
        display_name=user.display_name,
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        roles=sorted(principal.roles),
        permissions=sorted(principal.permissions),
    )


@admin.get("/documents")
def list_documents(principal: PrincipalDep, services: ServicesDep) -> list[DocumentOut]:
    query = select(Document).where(Document.tenant_id == principal.tenant_id).order_by(Document.id)
    with services.db.session() as session:
        rows = session.scalars(query).all()
    return [
        DocumentOut.model_validate(row)
        for row in rows
        if not row.allowed_roles or principal.has_role(*row.allowed_roles)
    ]


@admin.get("/tools")
def list_tools(principal: PrincipalDep, services: ServicesDep) -> list[dict[str, Any]]:
    policy = services.policies.active(principal.tenant_id)
    rules = policy.document.authorization
    with services.db.session() as session:
        tenant = session.get(Tenant, principal.tenant_id)

    def status(tool: ToolSpec) -> dict[str, Any]:
        return {
            **tool.model_dump(mode="json"),
            "enabled": tool.name not in rules.disabled_tools,
            "tenant_allowed": bool(
                tenant
                and (tool.external or tool.name in tenant.allowed_tools)
                and tool.operation.value in tenant.allowed_operations
            ),
            "you_may_use": tool.operation in principal.permissions,
        }

    return [status(tool) for tool in ToolRegistry(tuple(rules.external_tools)).all()]


@admin.get("/config")
def configuration(principal: AnalystDep, services: ServicesDep) -> dict[str, Any]:
    """Effective settings. Secrets are reported as set or not set."""
    settings = services.settings
    probe = services.detector.inspect("status check")
    return {
        "version": __version__,
        "environment": settings.environment,
        "database": services.db.engine.dialect.name,
        "provider": {"name": services.provider.name, "model": settings.provider_model},
        "detection_layers": probe.layers,
        "name_recognition": services.pii.ner_status,
        "reversible_tokens": services.vault.reversible,
        "development_secret": settings.uses_dev_secret,
        "limits": {
            "max_content_chars": settings.max_content_chars,
            "max_body_bytes": settings.max_body_bytes,
            "rate_limit_per_minute": settings.rate_limit_per_minute,
            "approval_ttl_minutes": settings.approval_ttl_minutes,
            "event_retention_days": settings.event_retention_days,
        },
        "sources": {
            source.value: Segment(source=source, content="").trust.value for source in SourceType
        },
        "roles": {role: sorted(allowed) for role, allowed in ROLE_PERMISSIONS.items()},
    }
