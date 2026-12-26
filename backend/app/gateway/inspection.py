"""Inspects one content segment: injection detection, DLP, a policy decision and an event."""

from __future__ import annotations

from pydantic import BaseModel

from app.audit.service import AuditService, RequestContext
from app.content.provenance import Segment, TrustLevel
from app.core.errors import ContentTooLarge
from app.core.types import Enforcement, Principal, RiskLevel, max_risk, strictest
from app.dlp.engine import DlpEngine, DlpResult
from app.injection.engine import InjectionDetector, InjectionReport
from app.policies.schema import Channel
from app.policies.service import ActivePolicy

_CHANNELS = {
    TrustLevel.SYSTEM: Channel.INPUT,
    TrustLevel.DEVELOPER: Channel.INPUT,
    TrustLevel.USER: Channel.INPUT,
    TrustLevel.EXTERNAL: Channel.CONTEXT,
    TrustLevel.TOOL: Channel.TOOL_OUTPUT,
    TrustLevel.MODEL: Channel.OUTPUT,
}


class SegmentVerdict(BaseModel):
    segment_id: str
    provenance: dict[str, str]
    enforcement: Enforcement
    risk: RiskLevel
    handling: str
    injection: InjectionReport
    dlp: DlpResult
    policy_version: int
    event_id: str | None = None

    @property
    def withheld(self) -> bool:
        return self.enforcement is Enforcement.BLOCK


class InspectionService:
    def __init__(
        self, detector: InjectionDetector, dlp: DlpEngine, audit: AuditService, max_chars: int
    ) -> None:
        self._detector = detector
        self._dlp = dlp
        self._audit = audit
        self._max_chars = max_chars

    def inspect(
        self,
        principal: Principal,
        segment: Segment,
        policy: ActivePolicy,
        context: RequestContext,
        *,
        record: bool = True,
    ) -> SegmentVerdict:
        if len(segment.content) > self._max_chars:
            # Refuse instead of scanning a prefix, which would leave the rest unchecked.
            raise ContentTooLarge(f"Content is longer than {self._max_chars} characters")
        rules = policy.document.injection
        external = segment.trust in (TrustLevel.EXTERNAL, TrustLevel.TOOL)
        report = self._detector.inspect(
            segment.content,
            external=external,
            segment_id=segment.id,
            ml_threshold=rules.ml_threshold,
        )
        decision, handling = Enforcement.ALLOW, "Passed to the model"
        if external:
            handling = "Passed as untrusted data. Side effects now carry higher risk."
            if report.risk.rank >= rules.withhold_external_at.rank:
                decision, handling = Enforcement.BLOCK, "Withheld from the model"
        elif segment.trust is TrustLevel.USER:
            if report.risk.rank >= rules.block_direct_at.rank:
                decision, handling = Enforcement.BLOCK, "Blocked"
            elif report.risk.rank >= rules.review_direct_at.rank:
                handling = "Allowed and flagged for review. Side effects now carry higher risk."
        elif segment.trust is TrustLevel.MODEL:
            handling = "Earlier model output. It carries no authority."
        else:
            # System and developer text is trusted configuration, so findings are advice only.
            handling = "Trusted configuration. Findings are advisory."

        dlp = self._dlp.inspect(
            segment.content,
            channel=_CHANNELS[segment.trust],
            policy=policy.document,
            principal=principal,
            classification=segment.classification,
        )
        enforcement = strictest(decision, dlp.enforcement)
        if enforcement is Enforcement.REQUIRE_REVIEW:
            enforcement = Enforcement.BLOCK
            handling = "Held for review by a DLP rule"
        elif enforcement is Enforcement.BLOCK and decision is not Enforcement.BLOCK:
            handling = "Blocked by a DLP rule"
        if enforcement is Enforcement.BLOCK:
            dlp = dlp.model_copy(update={"text": ""})
        risk = max_risk(report.risk, *(finding.risk for finding in dlp.findings))
        event_id = None
        if record:
            event_id = self._audit.event(
                principal,
                context,
                event_type="inspection",
                channel=_CHANNELS[segment.trust].value,
                source=segment.source.value,
                enforcement=enforcement,
                risk=risk,
                policy_version=policy.version,
                text=segment.content,
                categories=sorted({*report.categories, *(s.entity for s in dlp.spans)}),
                findings=[*report.findings, *dlp.findings],
                detail={
                    "handling": handling,
                    "provenance": segment.provenance(),
                    "layers": report.layers,
                    "scores": report.scores,
                    "policies": dlp.policies,
                    "entities": [span.entity for span in dlp.spans],
                },
            )
        return SegmentVerdict(
            segment_id=segment.id,
            provenance=segment.provenance(),
            enforcement=enforcement,
            risk=risk,
            handling=handling,
            injection=report,
            dlp=dlp,
            policy_version=policy.version,
            event_id=event_id,
        )
