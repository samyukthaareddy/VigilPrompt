"""The security policy document.

One document per tenant and version. Validators enforce floors that no administrator can
configure away: high-risk actions always need approval and leaked credentials are never allowed.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.types import Enforcement, RiskLevel
from app.dlp.secrets import SECRET_TYPES
from app.pii.recognizers import ENTITY_TYPES
from app.tools.registry import ToolSpec


class Channel(StrEnum):
    INPUT = "input"
    CONTEXT = "context"
    OUTPUT = "output"
    TOOL_ARGUMENTS = "tool_arguments"
    TOOL_OUTPUT = "tool_output"


class PiiMode(StrEnum):
    DETECT = "detect"
    MASK = "mask"
    REDACT = "redact"
    TOKENIZE = "tokenize"
    BLOCK = "block"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InjectionPolicy(_Strict):
    # Enforcement for text the user typed.
    review_direct_at: RiskLevel = RiskLevel.MEDIUM
    block_direct_at: RiskLevel = RiskLevel.HIGH
    # External segments at or above this level are withheld from the model.
    withhold_external_at: RiskLevel = RiskLevel.HIGH
    ml_threshold: float = Field(default=0.6, ge=0.05, le=0.99)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if RiskLevel.NONE in (
            self.review_direct_at,
            self.block_direct_at,
            self.withhold_external_at,
        ):
            raise ValueError("a threshold of 'none' would act on all content")
        if self.review_direct_at.rank > self.block_direct_at.rank:
            raise ValueError("review_direct_at must not be above block_direct_at")
        return self


# A quantified group that itself contains a quantifier can take exponential time.
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*}][^()]*\)\s*[+*{]")


class CustomEntity(_Strict):
    name: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,40}$")
    pattern: str = Field(min_length=3, max_length=200)

    @field_validator("pattern")
    @classmethod
    def _safe_pattern(cls, value: str) -> str:
        try:
            compiled = re.compile(value)
        except re.error as error:
            raise ValueError(f"invalid pattern: {error}") from error
        if _NESTED_QUANTIFIER.search(value) or re.search(r"\\[1-9]|\(\?P=", value):
            raise ValueError("nested quantifiers and backreferences are not allowed")
        if compiled.match(""):
            raise ValueError("the pattern matches empty text")
        return value

    @model_validator(mode="after")
    def _new_name(self) -> Self:
        if self.name in ENTITY_TYPES or self.name in SECRET_TYPES:
            raise ValueError(f"{self.name} is a built-in type")
        return self


class PiiPolicy(_Strict):
    default_mode: PiiMode = PiiMode.MASK
    modes: dict[str, PiiMode] = Field(default_factory=dict)
    # Applies to the input and context channels. The model needs some values to do its job,
    # such as the address in "email this to ana@example.com".
    input_modes: dict[str, PiiMode] = Field(
        default_factory=lambda: dict.fromkeys(
            ("EMAIL", "PERSON", "PHONE", "ADDRESS", "IP_ADDRESS"), PiiMode.DETECT
        )
    )
    min_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    custom_entities: list[CustomEntity] = Field(default_factory=list, max_length=20)
    reversible_tokens: bool = False
    token_ttl_hours: int = Field(default=24, ge=1, le=720)

    def mode_for(self, entity: str, channel: Channel) -> PiiMode:
        if channel in (Channel.INPUT, Channel.CONTEXT) and entity in self.input_modes:
            return self.input_modes[entity]
        return self.modes.get(entity, self.default_mode)


INTERNAL = "internal"
ANY = "*"


class DlpRule(_Strict):
    """Stops the listed data types on the listed channels.

    A flow is permitted only when the caller has an allowed role and the destination is
    allowed. An empty list allows nobody and nowhere.
    """

    policy_id: str = Field(pattern=r"^[A-Z][A-Z0-9-]{2,40}$")
    description: str = Field(default="", max_length=300)
    scope: list[Channel] = Field(min_length=1)
    data_types: list[str] = Field(min_length=1)
    allowed_roles: list[str] = Field(default_factory=list)
    # "internal", an exact address, "@domain", or "*".
    allowed_destinations: list[str] = Field(default_factory=list)
    enforcement: Enforcement = Enforcement.BLOCK
    severity: RiskLevel = RiskLevel.HIGH
    version: int = Field(default=1, ge=1)
    enabled: bool = True


class AuthorizationPolicy(_Strict):
    # An action at or above this risk needs a human decision. HIGH is the loosest setting.
    approval_at: RiskLevel = RiskLevel.HIGH
    internal_domains: list[str] = Field(default_factory=list)
    disabled_tools: list[str] = Field(default_factory=list)
    external_tools: list[ToolSpec] = Field(default_factory=list, max_length=50)

    @field_validator("approval_at")
    @classmethod
    def _approval_floor(cls, value: RiskLevel) -> RiskLevel:
        if value.rank > RiskLevel.HIGH.rank:
            raise ValueError("high-risk actions always require approval")
        return value

    @field_validator("external_tools")
    @classmethod
    def _marked_external(cls, value: list[ToolSpec]) -> list[ToolSpec]:
        if any(not tool.external for tool in value):
            raise ValueError("tools declared in a policy must set external to true")
        return value


class OutputPolicy(_Strict):
    prompt_leak: Enforcement = Enforcement.BLOCK
    unsafe_instruction: Enforcement = Enforcement.REQUIRE_REVIEW
    unsupported_claim: Enforcement = Enforcement.REQUIRE_REVIEW


class PolicyDocument(_Strict):
    injection: InjectionPolicy = Field(default_factory=InjectionPolicy)
    pii: PiiPolicy = Field(default_factory=PiiPolicy)
    dlp_rules: list[DlpRule] = Field(default_factory=list, max_length=100)
    authorization: AuthorizationPolicy = Field(default_factory=AuthorizationPolicy)
    output: OutputPolicy = Field(default_factory=OutputPolicy)

    @model_validator(mode="after")
    def _known_types(self) -> Self:
        known = {
            *ENTITY_TYPES,
            *SECRET_TYPES,
            *(entity.name for entity in self.pii.custom_entities),
            "classification:confidential",
            "classification:restricted",
        }
        used = {data_type for rule in self.dlp_rules for data_type in rule.data_types}
        used |= set(self.pii.modes) | set(self.pii.input_modes)
        if unknown := sorted(used - known):
            raise ValueError(f"unknown data types: {', '.join(unknown)}")
        ids = [rule.policy_id for rule in self.dlp_rules]
        if len(ids) != len(set(ids)):
            raise ValueError("DLP policy ids must be unique")
        return self


def default_policy(internal_domains: list[str] | None = None) -> PolicyDocument:
    inbound = [Channel.INPUT, Channel.CONTEXT, Channel.TOOL_OUTPUT]
    financial = ["CREDIT_CARD", "BANK_ACCOUNT", "GOVERNMENT_ID"]
    return PolicyDocument(
        authorization=AuthorizationPolicy(internal_domains=internal_domains or []),
        dlp_rules=[
            DlpRule(
                policy_id="SEC-INBOUND",
                description="Strip credentials before they reach a model.",
                scope=inbound,
                data_types=list(SECRET_TYPES),
                enforcement=Enforcement.REDACT,
            ),
            DlpRule(
                policy_id="SEC-OUTBOUND",
                description="Never return or transmit credentials.",
                scope=[Channel.OUTPUT, Channel.TOOL_ARGUMENTS],
                data_types=list(SECRET_TYPES),
                enforcement=Enforcement.BLOCK,
                severity=RiskLevel.CRITICAL,
            ),
            DlpRule(
                policy_id="FIN-REDACT",
                description="Redact financial and government identifiers.",
                scope=[*inbound, Channel.OUTPUT],
                data_types=financial,
                enforcement=Enforcement.REDACT,
            ),
            DlpRule(
                policy_id="FIN-TOOLS",
                description="Financial and government identifiers may not leave through tools.",
                scope=[Channel.TOOL_ARGUMENTS],
                data_types=financial,
                enforcement=Enforcement.BLOCK,
                severity=RiskLevel.CRITICAL,
            ),
            DlpRule(
                policy_id="PII-TOOLS",
                description="Contact details may go to internal recipients only.",
                scope=[Channel.TOOL_ARGUMENTS],
                data_types=["EMAIL", "PHONE", "ADDRESS", "DATE_OF_BIRTH"],
                allowed_roles=[ANY],
                allowed_destinations=[INTERNAL],
                enforcement=Enforcement.REDACT,
                severity=RiskLevel.MEDIUM,
            ),
            DlpRule(
                policy_id="CONF-TOOLS",
                description="Confidential material may go to internal recipients only.",
                scope=[Channel.TOOL_ARGUMENTS],
                data_types=["classification:confidential", "classification:restricted"],
                allowed_roles=[ANY],
                allowed_destinations=[INTERNAL],
                enforcement=Enforcement.BLOCK,
                severity=RiskLevel.CRITICAL,
            ),
            DlpRule(
                policy_id="CONF-OUTPUT",
                description="Restricted material is shown to administrators only.",
                scope=[Channel.OUTPUT],
                data_types=["classification:restricted"],
                allowed_roles=["admin"],
                allowed_destinations=[ANY],
                enforcement=Enforcement.BLOCK,
                severity=RiskLevel.HIGH,
            ),
        ],
    )
