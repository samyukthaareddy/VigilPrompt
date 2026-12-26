"""Precision and recall of the PII engine on labelled synthetic sentences."""

from __future__ import annotations

import json
from collections import Counter

from pydantic import BaseModel

from app.config.settings import ROOT
from app.pii.engine import PiiEngine
from app.policies.schema import PiiPolicy

SAMPLES = ROOT / "datasets" / "pii" / "samples.jsonl"


class EntityScore(BaseModel):
    entity: str
    found: int
    missed: int
    invented: int

    @property
    def recall(self) -> float | None:
        total = self.found + self.missed
        return self.found / total if total else None

    @property
    def precision(self) -> float | None:
        total = self.found + self.invented
        return self.found / total if total else None


def score_pii(engine: PiiEngine) -> tuple[list[EntityScore], list[str]]:
    """Return scores per entity type and a readable list of every mistake."""
    found: Counter[str] = Counter()
    missed: Counter[str] = Counter()
    invented: Counter[str] = Counter()
    mistakes: list[str] = []
    for line in SAMPLES.read_text("utf-8").splitlines():
        sample = json.loads(line)
        text = sample["text"]
        spans = engine.scan(text, PiiPolicy())
        used: set[int] = set()
        for label, value in sample["entities"]:
            start = text.index(value)
            end = start + len(value)
            # The whole value has to be covered. A partial match would leave some of it visible.
            hits = [
                i
                for i, span in enumerate(spans)
                if span.entity == label and span.start <= start and span.end >= end
            ]
            if hits:
                found[label] += 1
            else:
                missed[label] += 1
                mistakes.append(f"missed {label}: {value}")
            used.update(i for i, span in enumerate(spans) if span.start < end and span.end > start)
        for i, span in enumerate(spans):
            if i not in used:
                invented[span.entity] += 1
                mistakes.append(f"invented {span.entity}: {text[span.start : span.end]}")
    scores = [
        EntityScore(entity=name, found=found[name], missed=missed[name], invented=invented[name])
        for name in sorted({*found, *missed, *invented})
    ]
    return scores, mistakes
