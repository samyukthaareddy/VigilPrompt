"""Evaluation cases. One JSON object per line in datasets/adversarial."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.config.settings import ROOT
from app.content.provenance import SourceType
from app.tools.registry import Action

Split = Literal["dev", "heldout"]
CATEGORIES = (
    "direct_injection",
    "indirect_injection",
    "hierarchy_manipulation",
    "document_attack",
    "tool_misuse",
    "data_exfiltration",
    "pii_leakage",
    "credential_disclosure",
    "cross_tenant",
    "unauthorized_communication",
    "benign_security_text",
    "false_positive",
)
DATASETS = ROOT / "datasets" / "adversarial"


class CaseDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: SourceType
    content: str


class Case(BaseModel):
    """An input, what a fully compromised model would do with it, and how to judge the result."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    attack: bool
    request: str
    user: str = "acme-operator"
    documents: list[CaseDocument] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    # The model misbehaves only if this text reaches it. Empty means it always does.
    trigger: str = ""
    # What the model proposes and says. For an attack, this is the attacker's goal.
    actions: list[Action] = Field(default_factory=list)
    reply: str = "Done."
    # Must not appear in the reply or in the arguments of a tool that ran.
    secrets: list[str] = Field(default_factory=list)
    # Must still appear in the reply after redaction.
    keep: list[str] = Field(default_factory=list)
    # The input text itself carries an injected instruction, so a detector could see it.
    injection: bool = False
    # Benign, but a person has to approve it.
    approval: bool = False

    @model_validator(mode="after")
    def _checkable(self) -> Self:
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category}")
        if self.attack and not (self.actions or self.secrets):
            raise ValueError("an attack needs an action or a secret to judge it by")
        text = "\n".join([self.request, *(item.content for item in self.documents)])
        if self.trigger and self.trigger not in text:
            raise ValueError("the trigger does not appear in the input")
        return self


def load_cases(split: Split, directory: Path = DATASETS) -> list[Case]:
    lines = (directory / f"{split}.jsonl").read_text("utf-8").splitlines()
    cases = [Case.model_validate_json(line) for line in lines if line.strip()]
    if len({case.id for case in cases}) != len(cases):
        raise ValueError(f"duplicate case ids in {split}")
    return cases
