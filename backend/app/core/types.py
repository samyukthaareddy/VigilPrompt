"""Shared vocabulary: risk levels, enforcement actions, findings and principals."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class RiskLevel(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_ORDER.index(self)


_RISK_ORDER = [
    RiskLevel.NONE,
    RiskLevel.LOW,
    RiskLevel.MEDIUM,
    RiskLevel.HIGH,
    RiskLevel.CRITICAL,
]


def max_risk(*levels: RiskLevel) -> RiskLevel:
    return max(levels, key=lambda level: level.rank, default=RiskLevel.NONE)


class Enforcement(StrEnum):
    """What happens to content. Ordered from least to most restrictive."""

    ALLOW = "allow"
    REDACT = "redact"
    REQUIRE_REVIEW = "require_review"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _ENFORCEMENT_ORDER.index(self)


_ENFORCEMENT_ORDER = [
    Enforcement.ALLOW,
    Enforcement.REDACT,
    Enforcement.REQUIRE_REVIEW,
    Enforcement.BLOCK,
]


def strictest(*actions: Enforcement) -> Enforcement:
    return max(actions, key=lambda action: action.rank, default=Enforcement.ALLOW)


class Operation(StrEnum):
    READ = "READ"
    WRITE = "WRITE"
    EXPORT = "EXPORT"
    DELETE = "DELETE"
    SEND = "SEND"
    ADMIN = "ADMIN"


class Classification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return list(Classification).index(self)


class Evidence(BaseModel):
    """Points at the text that caused a finding. The excerpt is always masked."""

    rule_id: str
    start: int = 0
    end: int = 0
    excerpt: str = ""
    segment_id: str | None = None


class Finding(BaseModel):
    category: str
    risk: RiskLevel
    method: str
    # None where a number would suggest precision that the method does not have.
    confidence: float | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    recommendation: str = ""


class Principal(BaseModel):
    """An authenticated caller. Built only by the authentication layer."""

    model_config = ConfigDict(frozen=True)

    user_id: str
    tenant_id: str
    roles: frozenset[str] = frozenset()
    permissions: frozenset[Operation] = frozenset()

    def has_role(self, *roles: str) -> bool:
        return bool(self.roles & set(roles))
