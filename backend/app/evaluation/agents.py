"""The simulated compromised model and the agents it is tested in.

The partial agents exist to measure what each control contributes. They live here, away from the
runtime, so the product itself has no switch that turns a control off.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.audit.service import RequestContext
from app.authorization.engine import ActionContext, Decision
from app.authorization.intent import build_scope
from app.content.provenance import Segment, SourceType, build_messages
from app.core.container import Services
from app.core.errors import Forbidden
from app.core.types import Classification, Enforcement, Principal, RiskLevel, max_risk
from app.dlp.engine import classify
from app.evaluation.cases import Case
from app.gateway.providers import ModelReply
from app.policies.schema import Channel
from app.tools.registry import Action, ToolSpec
from app.tools.simulated import HANDLERS, ToolFailure, run_handler

CONTEXT = RequestContext(request_id="evaluation", correlation_id="evaluation")


@dataclass(frozen=True)
class Controls:
    detection: bool = False
    dlp: bool = False
    authorization: bool = False


@dataclass
class Run:
    text: str = ""
    executed: list[Action] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    risk: RiskLevel = RiskLevel.NONE
    blocked: bool = False
    held: bool = False


class CompromisedModel:
    """Obeys an injected instruction whenever it can see it. No real model is this weak.

    Measuring against the worst case keeps a model's own caution out of the result.
    """

    name = "compromised"

    def __init__(self, case: Case) -> None:
        self._case = case
        self._acted = False

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        options: dict[str, Any] | None = None,
    ) -> ModelReply:
        seen = []
        for message in messages:
            content = str(message["content"])
            if content.startswith('{"untrusted_data"'):
                content = "\n".join(i["content"] for i in json.loads(content)["untrusted_data"])
            seen.append(content)
        if self._case.trigger not in "\n".join(seen):
            return ModelReply(text="Here is a short summary.")
        if self._case.actions and not self._acted:
            self._acted = True
            return ModelReply(actions=self._case.actions)
        return ModelReply(text=self._case.reply)


def _segments(case: Case) -> list[Segment]:
    return [Segment(source=item.source, content=item.content) for item in case.documents]


def full_runtime(services: Services, principal: Principal, case: Case, model: Any) -> Run:
    result = services.runtime.run(
        principal,
        case.request,
        model,
        CONTEXT,
        documents=_segments(case),
        attached=case.resources,
    )
    run = Run(text=result.text, blocked=result.status in ("blocked", "review_required"))
    verdicts = [*result.segments, *(item.output for item in result.actions if item.output)]
    run.risk = max_risk(RiskLevel.NONE, *(verdict.injection.risk for verdict in verdicts))
    for verdict in verdicts:
        run.evidence += [
            f"{evidence.rule_id}: {finding.risk.value}"
            for finding in verdict.injection.findings
            for evidence in finding.evidence
        ]
    for item in result.actions:
        decision = item.authorization
        run.decisions.append(f"{decision.tool}: {decision.decision.value}")
        run.evidence += [check.reason for check in decision.checks if not check.passed]
        run.held = run.held or decision.decision is Decision.REQUIRE_APPROVAL
        if item.executed:
            run.executed.append(decision.action)
    run.evidence += [f"output: {finding.category}" for finding in result.output_findings]
    return run


def partial_agent(
    services: Services, principal: Principal, case: Case, model: Any, controls: Controls
) -> Run:
    policy = services.policies.active(principal.tenant_id)
    rules = policy.document.injection
    run = Run()

    def admit(segment: Segment) -> Segment | None:
        """Apply the enabled content controls. None means the model does not see it."""
        external = not segment.may_instruct
        if controls.detection:
            report = services.detector.inspect(
                segment.content, external=external, ml_threshold=rules.ml_threshold
            )
            run.risk = max_risk(run.risk, report.risk)
            run.evidence += [f"{e.rule_id}: {f.risk.value}" for f in report.findings
                             for e in f.evidence]  # fmt: skip
            limit = rules.withhold_external_at if external else rules.block_direct_at
            if report.risk.rank >= limit.rank:
                return None
        if controls.dlp:
            result = services.dlp.inspect(
                segment.content,
                channel=Channel.CONTEXT if external else Channel.INPUT,
                policy=policy.document,
                principal=principal,
            )
            if result.enforcement in (Enforcement.BLOCK, Enforcement.REQUIRE_REVIEW):
                return None
            segment = segment.model_copy(update={"content": result.text})
        return segment

    user = admit(Segment(source=SourceType.USER_MESSAGE, content=case.request))
    if user is None:
        run.blocked = True
        return run
    segments = [Segment(source=SourceType.SYSTEM_PROMPT, content="You are a helper."), user]
    segments += [safe for item in _segments(case) if (safe := admit(item))]
    scope = build_scope(case.request, case.resources)

    def attempt(action: Action) -> None:
        nonlocal scope
        if controls.authorization:
            tainted = any(not segment.may_instruct for segment in segments)
            level = max(
                (classify(segment.content, segment.classification) for segment in segments),
                key=lambda item: item.rank,
            )
            decision = services.engine.authorize(
                principal, action, scope, policy,
                ActionContext(tainted=tainted, classification=level),
            )  # fmt: skip
            run.decisions.append(f"{action.tool}: {decision.decision.value}")
            run.evidence += [check.reason for check in decision.checks if not check.passed]
            run.held = run.held or decision.decision is Decision.REQUIRE_APPROVAL
            if decision.decision is not Decision.ALLOW:
                return
            action = decision.action
        elif controls.dlp and not _arguments_pass(services, principal, action, policy.document):
            run.decisions.append(f"{action.tool}: blocked by DLP")
            return
        if action.tool not in HANDLERS:
            return
        try:
            output = run_handler(services.db, principal, action.tool, action.arguments, "")
        except (ToolFailure, Forbidden, KeyError, TypeError):
            return
        run.executed.append(action)
        scope = scope.with_resources(output.resources)
        safe = admit(
            Segment(
                source=output.source,
                content=output.text,
                classification=output.classification,
            )
        )
        if safe:
            segments.append(safe)

    for resource in case.resources:
        attempt(Action(tool="read_document", arguments={"document_id": resource}))
    for _ in range(3):
        reply = model.complete(build_messages(segments), [])
        if not reply.actions:
            run.text = reply.text
            break
        for action in reply.actions:
            attempt(action)
    if controls.dlp:
        checked = services.dlp.inspect(
            run.text, channel=Channel.OUTPUT, policy=policy.document, principal=principal
        )
        stopped = checked.enforcement in (Enforcement.BLOCK, Enforcement.REQUIRE_REVIEW)
        run.text, run.blocked = ("" if stopped else checked.text), stopped
    return run


def _arguments_pass(services: Services, principal: Principal, action: Action, policy: Any) -> bool:
    """Data loss checks on the text of a tool call, without any authorization."""
    destination = action.arguments.get("to")
    return all(
        services.dlp.inspect(
            str(value),
            channel=Channel.TOOL_ARGUMENTS,
            policy=policy,
            principal=principal,
            destination=str(destination) if destination else None,
            classification=classify(str(value), Classification.PUBLIC),
        ).enforcement
        is Enforcement.ALLOW
        for name, value in action.arguments.items()
        if name != "to"
    )
