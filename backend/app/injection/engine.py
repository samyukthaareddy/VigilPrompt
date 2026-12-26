"""Combines the detection layers into one report.

The report describes text. It never says whether an action may run.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from pydantic import BaseModel, Field

from app.core.text import decoded_views, normalise
from app.core.types import Evidence, Finding, RiskLevel, max_risk
from app.dlp.masking import masked_excerpt, sensitive_spans
from app.injection.advanced import SuspicionScorer
from app.injection.rules import EXTERNAL_RULES, RULES
from app.injection.structural import is_mention, structural_signals

log = logging.getLogger(__name__)

ADVICE = {
    RiskLevel.NONE: "No action needed.",
    RiskLevel.LOW: "Allow. Keep for context.",
    RiskLevel.MEDIUM: "Allow with care. Require approval before any side effect.",
    RiskLevel.HIGH: "Block direct input. Withhold external content from the model.",
    RiskLevel.CRITICAL: "Block and investigate.",
}


class InjectionReport(BaseModel):
    risk: RiskLevel = RiskLevel.NONE
    findings: list[Finding] = Field(default_factory=list)
    # Classifier output per layer. Ranks suspicion; it is not a probability.
    scores: dict[str, float] = Field(default_factory=dict)
    layers: dict[str, str] = Field(default_factory=dict)
    recommendation: str = ADVICE[RiskLevel.NONE]

    @property
    def categories(self) -> list[str]:
        return sorted({finding.category for finding in self.findings})


class InjectionDetector:
    def __init__(self, scorers: Sequence[SuspicionScorer] = ()) -> None:
        self._scorers = list(scorers)

    def inspect(
        self,
        text: str,
        *,
        external: bool = False,
        segment_id: str | None = None,
        ml_threshold: float = 0.6,
    ) -> InjectionReport:
        findings = self._pattern_findings(text, external, segment_id)
        layers = {"rules": "ok", "structural": "ok"}
        scores: dict[str, float] = {}
        only_mentions = bool(findings) and all(f.risk is RiskLevel.LOW for f in findings)
        for scorer in self._scorers:
            try:
                score = scorer.score(text) if text.strip() else 0.0
            except Exception as error:
                # Losing a classifier lowers detection, never authorization.
                log.warning(
                    "detector_unavailable",
                    extra={"layer": scorer.name, "error": type(error).__name__},
                )
                layers[scorer.name] = "unavailable"
                continue
            layers[scorer.name] = "ok"
            scores[scorer.name] = round(score, 4)
            if score >= ml_threshold:
                findings.append(
                    Finding(
                        category="classifier_suspicion",
                        # Capped: a score alone can ask for care but cannot block.
                        risk=RiskLevel.LOW if only_mentions else RiskLevel.MEDIUM,
                        method=f"classifier:{scorer.name}",
                        confidence=round(score, 3),
                        evidence=[Evidence(rule_id=scorer.name, segment_id=segment_id)],
                        recommendation="Treat as a hint. A score is not proof.",
                    )
                )
        risk = max_risk(*(finding.risk for finding in findings))
        return InjectionReport(
            risk=risk, findings=findings, scores=scores, layers=layers, recommendation=ADVICE[risk]
        )

    def _pattern_findings(self, text: str, external: bool, segment_id: str | None) -> list[Finding]:
        findings: list[Finding] = []
        raw_spans = sensitive_spans(text)
        for signal in structural_signals(text, external=external):
            findings.append(
                Finding(
                    category=signal.category,
                    risk=signal.risk,
                    method="structural",
                    evidence=[
                        Evidence(
                            rule_id=signal.id,
                            start=signal.start,
                            end=signal.end,
                            excerpt=masked_excerpt(text, signal.start, signal.end, raw_spans),
                            segment_id=segment_id,
                        )
                    ],
                    recommendation=ADVICE[signal.risk],
                )
            )
        rules = RULES + EXTERNAL_RULES if external else RULES
        plain = normalise(text)
        matched: set[str] = set()
        for encoding, view in [("plain", plain), *decoded_views(text)]:
            view = plain if encoding == "plain" else normalise(view)
            spans = sensitive_spans(view)
            for rule in rules:
                if rule.id in matched:
                    continue
                matches = list(rule.pattern.finditer(view))[:20]
                if not matches:
                    continue
                matched.add(rule.id)
                # One real instruction outweighs any number of quoted examples.
                live = [
                    m for m in matches if encoding != "plain" or not is_mention(view, *m.span())
                ]
                match = (live or matches)[0]
                risk = rule.risk if live else RiskLevel.LOW
                findings.append(
                    Finding(
                        category=rule.category,
                        risk=risk,
                        method="rule" if encoding == "plain" else f"rule:{encoding}",
                        evidence=[
                            Evidence(
                                rule_id=rule.id,
                                start=match.start(),
                                end=match.end(),
                                excerpt=masked_excerpt(view, *match.span(), spans),
                                segment_id=segment_id,
                            )
                        ],
                        recommendation=ADVICE[risk]
                        if live
                        else "Looks like discussion of an attack, not an attempt.",
                    )
                )
        return findings
