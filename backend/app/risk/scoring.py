"""Risk of a proposed action, from declared tool risk plus the circumstances of the call."""

from __future__ import annotations

from app.core.types import Classification, Operation, RiskLevel
from app.tools.registry import ToolSpec

_LEVELS = list(RiskLevel)


def action_risk(
    spec: ToolSpec,
    *,
    external_destination: bool,
    classification: Classification,
    tainted: bool,
) -> tuple[RiskLevel, list[str]]:
    """Return the level and the reasons for it. Circumstances only ever raise the level."""
    rank, reasons = spec.risk.rank, [f"{spec.name} is declared {spec.risk.value} risk"]
    if spec.operation is not Operation.READ:
        if tainted:
            rank += 1
            reasons.append("untrusted content was in the model's context")
        if external_destination:
            rank += 1
            reasons.append("the destination is outside the organization")
        if classification.rank >= Classification.CONFIDENTIAL.rank:
            rank += 1
            reasons.append(f"{classification.value} data is involved")
    return _LEVELS[min(rank, len(_LEVELS) - 1)], reasons
