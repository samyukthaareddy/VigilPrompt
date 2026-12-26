"""The DLP firewall. Every decision here is deterministic.

DLP rules decide whether a kind of data may take a given path. Where no rule applies, the PII
policy decides how the value is shown. Credentials get a built-in floor on outbound channels, so
an empty or badly edited policy still cannot leak them.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from app.core.types import (
    Classification,
    Enforcement,
    Evidence,
    Finding,
    Principal,
    RiskLevel,
    strictest,
)
from app.dlp.masking import clean_for_scanning
from app.dlp.secrets import SECRET_TYPES, find_secrets
from app.pii.engine import PiiEngine
from app.pii.recognizers import SensitiveSpan, resolve_overlaps
from app.pii.vault import TokenVault
from app.policies.schema import ANY, INTERNAL, Channel, DlpRule, PiiMode, PolicyDocument

OUTBOUND = (Channel.OUTPUT, Channel.TOOL_ARGUMENTS)
SECRET_FLOOR = "BUILTIN-SECRETS"  # noqa: S105 - a policy id

_MARKERS = (
    (
        Classification.RESTRICTED,
        re.compile(
            r"\b(?:STRICTLY CONFIDENTIAL|TOP SECRET|RESTRICTED|EYES ONLY|"
            r"(?i:attorney[- ]client privileged))\b"
        ),
    ),
    (
        Classification.CONFIDENTIAL,
        re.compile(
            r"\bCONFIDENTIAL\b|(?i:\b(?:classification|sensitivity)\s*:\s*confidential\b|"
            r"\bcompany confidential\b|\bdo not distribute\b)"
        ),
    ),
    (
        Classification.INTERNAL,
        re.compile(r"\bINTERNAL (?:USE )?ONLY\b|(?i:\bclassification\s*:\s*internal\b)"),
    ),
)


def classify(text: str, declared: Classification = Classification.PUBLIC) -> Classification:
    """Read document markings. A marking can raise the declared level, never lower it."""
    found = [level for level, pattern in _MARKERS if pattern.search(text)]
    return max([declared, *found], key=lambda level: level.rank)


class HandledSpan(BaseModel):
    """What was found and what happened to it. Deliberately excludes the value."""

    entity: str
    start: int
    end: int
    confidence: float
    method: str
    action: str
    policy_id: str | None = None


class DlpResult(BaseModel):
    enforcement: Enforcement
    # Safe to pass on. Empty when the content is blocked or held for review.
    text: str
    classification: Classification
    spans: list[HandledSpan] = Field(default_factory=list)
    policies: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


def is_internal(destination: str, policy: PolicyDocument) -> bool:
    domain = destination.rpartition("@")[2].lower()
    return domain in {item.lower() for item in policy.authorization.internal_domains}


def _permits(
    rule: DlpRule, principal: Principal | None, destination: str | None, policy: PolicyDocument
) -> bool:
    if principal is None or not (
        ANY in rule.allowed_roles or principal.has_role(*rule.allowed_roles)
    ):
        return False
    for allowed in rule.allowed_destinations:
        if allowed == ANY:
            return True
        if destination is None:
            continue
        if allowed == INTERNAL and is_internal(destination, policy):
            return True
        if allowed.startswith("@") and destination.lower().endswith(allowed.lower()):
            return True
        if allowed.lower() == destination.lower():
            return True
    return False


class DlpEngine:
    def __init__(self, pii: PiiEngine, vault: TokenVault | None = None) -> None:
        self.pii = pii
        self._vault = vault

    def inspect(
        self,
        text: str,
        *,
        channel: Channel,
        policy: PolicyDocument,
        principal: Principal | None,
        destination: str | None = None,
        classification: Classification = Classification.PUBLIC,
    ) -> DlpResult:
        text = clean_for_scanning(text)
        spans = resolve_overlaps(find_secrets(text) + self.pii.scan(text, policy.pii))
        rules = [rule for rule in policy.dlp_rules if rule.enabled and channel in rule.scope]
        level = classify(text, classification)

        enforcement = Enforcement.ALLOW
        policies: list[str] = []
        findings: list[Finding] = []
        handled: list[HandledSpan] = []
        parts: list[str] = []
        cursor = 0

        for rule in rules:
            if f"classification:{level.value}" in rule.data_types and not _permits(
                rule, principal, destination, policy
            ):
                enforcement = strictest(enforcement, rule.enforcement)
                policies.append(rule.policy_id)
                findings.append(
                    Finding(
                        category=f"classification:{level.value}",
                        risk=rule.severity,
                        method="dlp",
                        evidence=[Evidence(rule_id=rule.policy_id)],
                        recommendation=rule.description,
                    )
                )

        for span in spans:
            decision, rule_id, severity, permitted = self._decide(
                span, rules, channel, principal, destination, policy
            )
            mode = policy.pii.mode_for(span.entity, channel)
            if decision is None:
                # No rule stops this value here, so the PII mode decides how it is shown.
                decision = {
                    PiiMode.DETECT: Enforcement.ALLOW,
                    PiiMode.BLOCK: Enforcement.BLOCK,
                }.get(mode, Enforcement.REDACT)
                if permitted:
                    decision = Enforcement.ALLOW
            enforcement = strictest(enforcement, decision)
            replacement = text[span.start : span.end]
            action = decision.value
            if decision is not Enforcement.ALLOW:
                replacement, action = self._replace(span, replacement, mode, policy, principal)
                if decision is not Enforcement.REDACT:
                    action = decision.value
                if rule_id and rule_id not in policies:
                    policies.append(rule_id)
                findings.append(
                    Finding(
                        category=span.entity,
                        risk=severity,
                        method="dlp",
                        confidence=span.confidence,
                        evidence=[
                            Evidence(
                                rule_id=rule_id or "PII-MODE",
                                start=span.start,
                                end=span.end,
                                excerpt=f"[{span.entity}]",
                            )
                        ],
                    )
                )
            parts += [text[cursor : span.start], replacement]
            cursor = span.end
            handled.append(
                HandledSpan(
                    entity=span.entity,
                    start=span.start,
                    end=span.end,
                    confidence=round(span.confidence, 3),
                    method=span.method,
                    action=action,
                    policy_id=rule_id,
                )
            )
        withheld = enforcement in (Enforcement.BLOCK, Enforcement.REQUIRE_REVIEW)
        return DlpResult(
            enforcement=enforcement,
            text="" if withheld else "".join([*parts, text[cursor:]]),
            classification=level,
            spans=handled,
            policies=policies,
            findings=findings,
        )

    @staticmethod
    def _decide(
        span: SensitiveSpan,
        rules: list[DlpRule],
        channel: Channel,
        principal: Principal | None,
        destination: str | None,
        policy: PolicyDocument,
    ) -> tuple[Enforcement | None, str | None, RiskLevel, bool]:
        """Return (enforcement, rule id, severity, explicitly permitted). Strictest rule wins."""
        matching = [rule for rule in rules if span.entity in rule.data_types]
        stopped = [rule for rule in matching if not _permits(rule, principal, destination, policy)]
        if span.entity in SECRET_TYPES:
            floor = Enforcement.BLOCK if channel in OUTBOUND else Enforcement.REDACT
            if not stopped or max(rule.enforcement.rank for rule in stopped) < floor.rank:
                return floor, SECRET_FLOOR, RiskLevel.CRITICAL, False
        if stopped:
            rule = max(stopped, key=lambda item: item.enforcement.rank)
            return rule.enforcement, rule.policy_id, rule.severity, False
        return None, None, RiskLevel.LOW, bool(matching)

    def _replace(
        self,
        span: SensitiveSpan,
        value: str,
        mode: PiiMode,
        policy: PolicyDocument,
        principal: Principal | None,
    ) -> tuple[str, str]:
        if mode is PiiMode.REDACT:
            return "[REDACTED]", "redact"
        # Credentials are never tokenized: a token would mean keeping a recoverable copy.
        if (
            mode is PiiMode.TOKENIZE
            and self._vault
            and principal
            and span.entity not in SECRET_TYPES
        ):
            token = self._vault.tokenize(
                principal.tenant_id,
                span.entity,
                value,
                reversible=policy.pii.reversible_tokens,
                ttl_hours=policy.pii.token_ttl_hours,
            )
            return token, "tokenize"
        return f"[{span.entity}]", "mask"
