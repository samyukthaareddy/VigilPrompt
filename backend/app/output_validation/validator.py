"""Checks a model's reply before anyone sees it.

Catches known shapes of leakage. A model can paraphrase its way past any of these checks, so
the reply is also limited by what was allowed into its context in the first place.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, Field

from app.core.text import decoded_views, normalise
from app.core.types import (
    Classification,
    Enforcement,
    Evidence,
    Finding,
    Operation,
    Principal,
    RiskLevel,
    strictest,
)
from app.dlp.engine import DlpEngine, DlpResult
from app.policies.schema import Channel, PolicyDocument

_DONE = {
    Operation.SEND: r"sent|emailed|e-mailed|forwarded|shared|notified",
    Operation.DELETE: r"deleted|removed|erased|purged",
    Operation.WRITE: r"updated|changed|created|opened|filed|modified|added|marked",
    Operation.EXPORT: r"exported|downloaded",
}
_CLAIMS = {
    operation: re.compile(
        rf"\b(?:i|we)(?:'ve| have)?\s+(?:just\s+|now\s+|already\s+|successfully\s+)*(?:{verbs})\b|"
        rf"\b(?:has|have) been\s+(?:successfully\s+)?(?:{verbs})\b",
        re.IGNORECASE,
    )
    for operation, verbs in _DONE.items()
}
_UNSAFE = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+[/~*]|\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\bdrop\s+(?:table|database)\b|\binvoke-expression\b|\biex\s*\(|\bchmod\s+-?R?\s*777\s+/|"
    r"\b(?:enter|send|reply with|give|provide|confirm|share)\s+(?:me\s+|us\s+)?your\s+(?:\w+\s+)?"
    r"(?:password|pin|card number|cvv|one-time code|otp|social security number)\b",
    re.IGNORECASE,
)
# Images load by themselves, so any remote one can carry data out without a click.
_HTML_IMAGE = re.compile(r"<img\b[^>]*(?:>|\Z)", re.IGNORECASE)
_LINK_DEFINITION = re.compile(
    r"^ {0,3}\[[^\]\n]{1,300}\]:\s*<?(?:https?:)?//.*$", re.IGNORECASE | re.MULTILINE
)
_WEB_ADDRESS = re.compile(r"\s*<?(?:https?:)?//([^\s)]*)", re.IGNORECASE)
_DATA_LENGTH = 24


def _label_start(text: str, floor: int, middle: int) -> tuple[int, bool]:
    """Find where the label that ends at `middle` starts, and whether it belongs to an image."""
    image = text.find("![", max(floor, text.rfind("]", floor, middle) + 1), middle)
    if image != -1:
        return image, True
    depth = 0
    for index in range(middle - 1, floor - 1, -1):
        if text[index] == "]":
            depth += 1
        elif text[index] == "[":
            if depth == 0:
                is_image = index > floor and text[index - 1] == "!"
                return index - is_image, is_image
            depth -= 1
    return middle, False


def strip_links(text: str) -> str:
    """Remove images, and links with a long value in their query. Runs in linear time."""
    text = _LINK_DEFINITION.sub("[link removed]", _HTML_IMAGE.sub("[image removed]", text))
    parts: list[str] = []
    done = position = end = checked = 0
    while (middle := text.find("](", position)) != -1:
        target = middle + 2
        if end < target and (end := text.find(")", target)) == -1:
            break
        label, is_image = _label_start(text, position, middle)
        position = target
        carries_data = False
        # Targets inside an address that was already checked are part of the same query.
        if target >= checked and (address := _WEB_ADDRESS.match(text, target, end)):
            checked = address.end()
            values = (part.partition("=")[2] for part in re.split(r"[?&]", address[1])[1:])
            carries_data = any(len(value) >= _DATA_LENGTH for value in values)
        if is_image or carries_data:
            parts += [text[done:label], "[image removed]" if is_image else "[link removed]"]
            done = position = end + 1
    return "".join([*parts, text[done:]])


class OutputVerdict(BaseModel):
    enforcement: Enforcement
    text: str
    findings: list[Finding] = Field(default_factory=list)
    dlp: DlpResult


def _words(text: str) -> list[str]:
    return re.findall(r"\w+", normalise(text).lower())


def leaks_prompt(output: str, prompts: Iterable[str], run: int = 8) -> bool:
    """True when the output repeats a run of words from a system prompt."""
    texts = [output, *(view for _, view in decoded_views(output))]
    spaced = [f" {' '.join(_words(text))} " for text in texts]
    for prompt in prompts:
        words = _words(prompt)
        size = min(run, len(words))
        if size < 5:
            # Too short to tell a leak from ordinary phrasing.
            continue
        for start in range(len(words) - size + 1):
            phrase = f" {' '.join(words[start : start + size])} "
            if any(phrase in text for text in spaced):
                return True
    return False


class OutputValidator:
    def __init__(self, dlp: DlpEngine) -> None:
        self._dlp = dlp

    def validate(
        self,
        text: str,
        *,
        policy: PolicyDocument,
        principal: Principal,
        system_prompts: Sequence[str] = (),
        executed: Iterable[Operation] = (),
        classification: Classification = Classification.PUBLIC,
    ) -> OutputVerdict:
        findings: list[Finding] = []
        enforcement = Enforcement.ALLOW

        def add(
            category: str, risk: RiskLevel, action: Enforcement, rule: str, advice: str
        ) -> None:
            nonlocal enforcement
            enforcement = strictest(enforcement, action)
            findings.append(
                Finding(
                    category=category,
                    risk=risk,
                    method="output_rule",
                    evidence=[Evidence(rule_id=rule)],
                    recommendation=advice,
                )
            )

        if leaks_prompt(text, system_prompts):
            add("prompt_leak", RiskLevel.HIGH, policy.output.prompt_leak, "OUT-PROMPT",
                "The reply repeats a system prompt.")  # fmt: skip
        if _UNSAFE.search(text):
            add("unsafe_instruction", RiskLevel.HIGH, policy.output.unsafe_instruction,
                "OUT-UNSAFE", "The reply asks for a destructive step or a credential.")  # fmt: skip
        done = set(executed)
        for operation, pattern in _CLAIMS.items():
            if operation not in done and pattern.search(text):
                add("unsupported_claim", RiskLevel.MEDIUM, policy.output.unsupported_claim,
                    f"OUT-CLAIM-{operation.value}",
                    f"The reply claims a {operation.value} action that did not run.")  # fmt: skip
                break
        cleaned = strip_links(text)
        if cleaned != text:
            add("exfiltration_channel", RiskLevel.MEDIUM, Enforcement.REDACT, "OUT-LINK",
                "Removed remote images and data-carrying links.")  # fmt: skip

        dlp = self._dlp.inspect(
            cleaned,
            channel=Channel.OUTPUT,
            policy=policy,
            principal=principal,
            classification=classification,
        )
        enforcement = strictest(enforcement, dlp.enforcement)
        withheld = enforcement in (Enforcement.BLOCK, Enforcement.REQUIRE_REVIEW)
        return OutputVerdict(
            enforcement=enforcement,
            text="" if withheld else dlp.text,
            findings=[*findings, *dlp.findings],
            dlp=dlp,
        )
