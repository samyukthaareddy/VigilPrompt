"""Request and response bodies. None of the request bodies can name a user, tenant or role."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.agents.runtime import AgentResult
from app.authorization.engine import AuthorizationResult
from app.content.provenance import SourceType
from app.core.types import Classification, Enforcement
from app.dlp.engine import HandledSpan
from app.gateway.chat import ContextItem
from app.gateway.inspection import SegmentVerdict
from app.policies.schema import Channel, PolicyDocument
from app.tools.registry import Action


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Row(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class InspectIn(_In):
    content: str = Field(min_length=1)
    source: SourceType = SourceType.USER_MESSAGE
    origin: str = Field(default="", max_length=300)
    classification: Classification = Classification.PUBLIC


class RedactIn(_In):
    text: str = Field(min_length=1)
    channel: Channel = Channel.OUTPUT


class RedactOut(BaseModel):
    text: str
    enforcement: Enforcement
    spans: list[HandledSpan]
    policies: list[str]
    policy_version: int


class RevealIn(_In):
    text: str = Field(min_length=1, max_length=100_000)
    reason: str = Field(min_length=5, max_length=300)


class ValidateActionIn(_In):
    user_request: str = Field(min_length=1, max_length=20_000)
    action: Action
    # Resources the application itself attached to the task.
    resources: list[str] = Field(default_factory=list, max_length=50)
    # False unless the application can state that the model saw no external content.
    context_is_trusted: bool = False
    classification: Classification = Classification.PUBLIC
    approval_id: str | None = Field(default=None, max_length=64)
    # Also run the tool when it is allowed. Built-in simulated tools only.
    execute: bool = False


class ActionOut(BaseModel):
    authorization: AuthorizationResult
    # What the application should run. DLP may have redacted some values.
    arguments: dict[str, Any] | None = None
    executed: bool = False
    result: str = ""
    output: SegmentVerdict | None = None


class AgentRunIn(_In):
    request: str = Field(min_length=1, max_length=20_000)
    documents: list[ContextItem] = Field(default_factory=list, max_length=20)
    resources: list[str] = Field(default_factory=list, max_length=20)
    # The demo models are scripted. "demo-gullible" obeys instructions found in documents.
    provider: Literal["configured", "demo", "demo-gullible"] = "configured"


class PendingAction(BaseModel):
    approval_id: str
    action: Action


class AgentRunOut(BaseModel):
    result: AgentResult
    # The caller resubmits one of these to /api/security/validate-action after approval.
    pending: list[PendingAction]


class PolicyIn(_In):
    document: PolicyDocument
    note: str = Field(default="", max_length=480)


class PolicyTestIn(_In):
    document: PolicyDocument
    text: str = Field(min_length=1, max_length=20_000)
    source: SourceType = SourceType.USER_MESSAGE


class PolicyTestOut(BaseModel):
    candidate: SegmentVerdict
    active: SegmentVerdict


class PolicyVersionOut(_Row):
    version: int
    active: bool
    note: str
    created_by: str
    created_at: datetime
    activated_at: datetime | None
    checksum: str


class ActivePolicyOut(BaseModel):
    version: int
    document: PolicyDocument


class EventOut(_Row):
    id: str
    request_id: str
    correlation_id: str
    user_id: str
    event_type: str
    channel: str
    source: str
    categories: list[Any]
    risk: str
    enforcement: str
    policy_version: int
    masked_text: str
    findings: list[Any]
    detail: dict[str, Any]
    review: str | None
    created_at: datetime


class EventPage(BaseModel):
    total: int
    items: list[EventOut]


class ReviewIn(_In):
    verdict: Literal["confirmed", "false_positive", "false_negative"]


class AuditOut(_Row):
    id: str
    position: int
    request_id: str
    user_id: str
    event: str
    enforcement: str
    policy_version: int
    evidence: list[Any]
    detail: dict[str, Any]
    approval_id: str | None
    created_at: datetime
    record_hash: str
    previous_hash: str


class ApprovalOut(_Row):
    id: str
    requested_by: str
    request_id: str
    tool: str
    masked_arguments: dict[str, Any]
    masked_request: str
    reasons: list[Any]
    risk: str
    status: str
    decided_by: str | None
    decision_note: str
    created_at: datetime
    decided_at: datetime | None
    expires_at: datetime


class DecisionIn(_In):
    approve: bool
    note: str = Field(default="", max_length=480)


class EvaluationIn(_In):
    split: Literal["dev", "heldout"] = "dev"
    configurations: list[Literal["A", "B", "C", "D", "E"]] = Field(
        default=["A", "B", "C", "D", "E"], min_length=1, max_length=5
    )


class EvaluationRow(_Row):
    id: str
    split: str
    created_by: str
    created_at: datetime


class MeOut(BaseModel):
    user_id: str
    display_name: str
    tenant_id: str
    tenant_name: str
    roles: list[str]
    permissions: list[str]


class DocumentOut(_Row):
    id: str
    title: str
    source: str
    classification: str


class Overview(BaseModel):
    hours: int
    events: int
    # True when the window holds more events than were counted.
    truncated: bool
    by_enforcement: dict[str, int]
    by_risk: dict[str, int]
    by_type: dict[str, int]
    by_source: dict[str, int]
    injection_categories: dict[str, int]
    entities: dict[str, int]
    failed_checks: dict[str, int]
    reviews: dict[str, int]
    timeline: list[dict[str, Any]]
    pending_approvals: int
