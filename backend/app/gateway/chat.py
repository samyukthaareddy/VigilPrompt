"""POST /v1/chat/completions: an inspected proxy with a tested subset of the OpenAI format.

Fields outside the subset are rejected instead of ignored. Tool calls in the reply have passed
authorization. Refused ones are removed and listed under `vigil`.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.agents.runtime import AgentRuntime
from app.audit.service import AuditService, RequestContext
from app.authorization.engine import ActionContext, AuthorizationResult, Decision
from app.authorization.intent import build_scope
from app.content.provenance import Segment, SourceType, build_messages
from app.core.errors import BadRequest
from app.core.types import Classification, Enforcement, Finding, Principal, RiskLevel
from app.dlp.engine import classify
from app.gateway.inspection import InspectionService, SegmentVerdict
from app.gateway.providers import Provider
from app.output_validation.validator import OutputValidator
from app.policies.service import PolicyService
from app.tools.registry import ToolRegistry


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TextPart(_Strict):
    type: Literal["text"]
    text: str


class ChatMessage(_Strict):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str | list[TextPart] | None = None
    name: str | None = Field(default=None, max_length=100)
    tool_call_id: str | None = Field(default=None, max_length=100)
    tool_calls: list[dict[str, Any]] | None = Field(default=None, max_length=50)

    @property
    def text(self) -> str:
        if isinstance(self.content, list):
            return "\n".join(part.text for part in self.content)
        return self.content or ""


class ToolFunction(BaseModel):
    # The caller's description and schema are ignored. The registered definition is used.
    name: str = Field(max_length=100)


class ToolChoice(BaseModel):
    type: Literal["function"]
    function: ToolFunction


class ContextItem(_Strict):
    """External content, kept apart from the conversation."""

    source: SourceType
    content: str
    origin: str = Field(default="", max_length=300)
    classification: Classification = Classification.PUBLIC


class VigilOptions(_Strict):
    context: list[ContextItem] = Field(default_factory=list, max_length=50)
    resources: list[str] = Field(default_factory=list, max_length=50)


class ChatRequest(_Strict):
    model: str = Field(max_length=200)
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)
    tools: list[ToolChoice] = Field(default_factory=list, max_length=50)
    tool_choice: Literal["auto", "none"] = "auto"
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, gt=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1, le=100_000)
    stop: str | list[str] | None = None
    seed: int | None = None
    vigil: VigilOptions = Field(default_factory=VigilOptions)


class ChatOutcome(BaseModel):
    text: str
    finish_reason: Literal["stop", "tool_calls", "content_filter"]
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    segments: list[SegmentVerdict] = Field(default_factory=list)
    actions: list[AuthorizationResult] = Field(default_factory=list)
    output_enforcement: Enforcement | None = None
    output_findings: list[Finding] = Field(default_factory=list)
    policy_version: int


_SOURCES = {
    "system": SourceType.SYSTEM_PROMPT,
    "developer": SourceType.DEVELOPER_PROMPT,
    "user": SourceType.USER_MESSAGE,
    "assistant": SourceType.MODEL_OUTPUT,
    "tool": SourceType.TOOL_OUTPUT,
}


class ChatGateway:
    def __init__(
        self,
        policies: PolicyService,
        inspection: InspectionService,
        runtime: AgentRuntime,
        validator: OutputValidator,
        audit: AuditService,
    ) -> None:
        self._policies = policies
        self._inspection = inspection
        self._runtime = runtime
        self._validator = validator
        self._audit = audit

    def complete(
        self,
        principal: Principal,
        body: ChatRequest,
        provider: Provider,
        context: RequestContext,
    ) -> ChatOutcome:
        policy = self._policies.active(principal.tenant_id)
        segments = [
            Segment(source=_SOURCES[message.role], content=message.text, origin=message.name or "")
            for message in body.messages
            if message.text
        ]
        for item in body.vigil.context:
            segment = Segment(**item.model_dump())
            if segment.may_instruct:
                raise BadRequest("vigil.context accepts external sources only")
            segments.append(segment)
        users = [segment for segment in segments if segment.source is SourceType.USER_MESSAGE]
        if not users:
            raise BadRequest("At least one user message is required")
        # Only the latest user message sets the task. Older turns cannot lend it authority.
        request = users[-1].content

        safe: list[Segment] = []
        verdicts: list[SegmentVerdict] = []
        level, flagged = Classification.PUBLIC, False
        for segment in segments:
            segment = segment.model_copy(
                update={"classification": classify(segment.content, segment.classification)}
            )
            verdict = self._inspection.inspect(principal, segment, policy, context)
            verdicts.append(verdict)
            if verdict.withheld:
                if segment.may_instruct:
                    outcome = ChatOutcome(
                        text="The request was blocked by the security policy.",
                        finish_reason="content_filter",
                        segments=verdicts,
                        policy_version=policy.version,
                    )
                    self._record(principal, context, outcome, "blocked")
                    return outcome
                continue
            if segment.source is SourceType.USER_MESSAGE:
                flagged = flagged or verdict.injection.risk.rank >= RiskLevel.MEDIUM.rank
            level = max(level, segment.classification, key=lambda item: item.rank)
            safe.append(segment.model_copy(update={"content": verdict.dlp.text}))

        registry = ToolRegistry(tuple(policy.document.authorization.external_tools))
        offered = [
            spec
            for tool in body.tools
            if body.tool_choice == "auto" and (spec := registry.get(tool.function.name))
        ]
        names = ("temperature", "top_p", "max_tokens", "stop", "seed")
        options = {name: value for name in names if (value := getattr(body, name)) is not None}
        if body.model != "default":
            options["model"] = body.model
        reply = provider.complete(build_messages(safe), offered, options)

        scope = build_scope(request, body.vigil.resources)
        action_context = ActionContext(
            tainted=flagged or any(not segment.may_instruct for segment in safe),
            classification=level,
        )
        results: list[AuthorizationResult] = []
        calls: list[dict[str, Any]] = []
        for index, action in enumerate(reply.actions[:20]):
            result = self._runtime.decide(
                principal, action, scope, policy, action_context, request, context
            )
            results.append(result)
            if result.decision is Decision.ALLOW:
                arguments = json.dumps(result.action.arguments)
                calls.append(
                    {
                        "id": f"call_{context.request_id[:16]}_{index}",
                        "type": "function",
                        "function": {"name": action.tool, "arguments": arguments},
                    }
                )
        output = self._validator.validate(
            reply.text,
            policy=policy.document,
            principal=principal,
            system_prompts=[
                s.content for s in safe if s.source in (_SOURCES["system"], _SOURCES["developer"])
            ],
            classification=level,
        )
        held = output.enforcement in (Enforcement.BLOCK, Enforcement.REQUIRE_REVIEW)
        text = "The reply was withheld by the security policy." if held else output.text
        if not text and results and not calls:
            text = "The proposed action was not authorized."
        outcome = ChatOutcome(
            text=text,
            finish_reason="content_filter" if held else "tool_calls" if calls else "stop",
            tool_calls=[] if held else calls,
            segments=verdicts,
            actions=results,
            output_enforcement=output.enforcement,
            output_findings=output.findings,
            policy_version=policy.version,
        )
        risks = [finding.risk for finding in output.findings]
        self._audit.event(
            principal,
            context,
            event_type="output",
            channel="output",
            source=SourceType.MODEL_OUTPUT.value,
            enforcement=output.enforcement,
            risk=max(risks, key=lambda item: item.rank, default=RiskLevel.NONE),
            policy_version=policy.version,
            text=reply.text,
            categories=sorted({finding.category for finding in output.findings}),
            findings=output.findings,
            detail={
                "entities": [span.entity for span in output.dlp.spans],
                "provider": provider.name,
            },
        )
        self._record(principal, context, outcome, output.enforcement.value)
        return outcome

    def _record(
        self, principal: Principal, context: RequestContext, outcome: ChatOutcome, state: str
    ) -> None:
        self._audit.record(
            principal,
            context,
            "chat_completion",
            state,
            outcome.policy_version,
            evidence=[item.event_id for item in outcome.segments if item.event_id],
            detail={"proposed": len(outcome.actions), "released": len(outcome.tool_calls)},
        )


def to_response(outcome: ChatOutcome, body: ChatRequest, context: RequestContext) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": outcome.text or None}
    if outcome.tool_calls:
        message["tool_calls"] = outcome.tool_calls
    return {
        "id": f"chatcmpl-{context.request_id}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body.model,
        "choices": [{"index": 0, "message": message, "finish_reason": outcome.finish_reason}],
        "vigil": {
            "request_id": context.request_id,
            "policy_version": outcome.policy_version,
            "segments": [segment.model_dump(mode="json") for segment in outcome.segments],
            "actions": [action.model_dump(mode="json") for action in outcome.actions],
            "output_enforcement": outcome.output_enforcement,
            "output_findings": [item.model_dump(mode="json") for item in outcome.output_findings],
        },
    }


def to_stream(response: dict[str, Any]) -> Iterator[str]:
    """Server-sent events for a reply that is already complete and checked.

    Tokens are not forwarded as they arrive: text that was sent cannot be withheld.
    """
    choice = response["choices"][0]
    head = {key: response[key] for key in ("id", "created", "model")}
    head["object"] = "chat.completion.chunk"

    def chunk(delta: dict[str, Any], finish: str | None = None) -> str:
        choices = [{"index": 0, "delta": delta, "finish_reason": finish}]
        return f"data: {json.dumps({**head, 'choices': choices})}\n\n"

    yield chunk({"role": "assistant", "content": choice["message"]["content"] or ""})
    calls = choice["message"].get("tool_calls")
    if calls:
        yield chunk({"tool_calls": [{"index": i, **call} for i, call in enumerate(calls)]})
    yield chunk({}, choice["finish_reason"])
    yield "data: [DONE]\n\n"
