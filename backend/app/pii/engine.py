"""PII detection: deterministic recognizers, optional Presidio NER, and custom entities."""

from __future__ import annotations

import logging
import re
import threading
from typing import Any, Protocol

from app.pii.recognizers import SensitiveSpan, find_pii
from app.policies.schema import PiiPolicy

log = logging.getLogger(__name__)


class NerLayer(Protocol):
    def find(self, text: str) -> list[SensitiveSpan]: ...


# Capitalised words the small spaCy model often mistakes for names.
_NOT_NAMES = re.compile(
    r"\b(?:invoice|report|summary|total|customer|account|policy|system|admin|support|team|dear|"
    r"hello|regards|thanks|subject|document|record|ticket|order|payment|bearer|docker|python|"
    r"kubernetes|email|phone|address|card|key|token|password|ignore|please)\b",
    re.IGNORECASE,
)


class PresidioNer:
    """Finds names through Presidio and the small English spaCy model.

    Loads on first use. The small model misses names and invents some; see docs/PII_HANDLING.md
    for measured rates.
    """

    def __init__(self) -> None:
        self._analyzer: Any = None
        self._lock = threading.Lock()

    def _load(self) -> Any:
        with self._lock:
            if self._analyzer is None:
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider

                provider = NlpEngineProvider(
                    nlp_configuration={
                        "nlp_engine_name": "spacy",
                        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
                    }
                )
                self._analyzer = AnalyzerEngine(
                    nlp_engine=provider.create_engine(), supported_languages=["en"]
                )
        return self._analyzer

    def find(self, text: str) -> list[SensitiveSpan]:
        results = self._load().analyze(
            text=text, language="en", entities=["PERSON", "PHONE_NUMBER"], score_threshold=0.4
        )
        spans = []
        for result in results:
            value = text[result.start : result.end]
            if result.entity_type == "PERSON":
                if not self._plausible_name(value):
                    continue
                entity = "PERSON"
            else:
                entity = "PHONE"
            spans.append(
                SensitiveSpan(entity, result.start, result.end, float(result.score), "presidio")
            )
        return spans

    @staticmethod
    def _plausible_name(value: str) -> bool:
        words = value.split()
        return (
            1 <= len(words) <= 4
            and "\n" not in value
            and len(value) > 2
            and not re.search(r"[\d_@/\\{}<>=\[\]]", value)
            and all(word[0].isupper() for word in words if word[0].isalpha())
            and not value.isupper()
            and not _NOT_NAMES.search(value)
        )


class PiiEngine:
    def __init__(self, ner: NerLayer | None = None) -> None:
        self._ner = ner
        self.ner_status = "ready" if ner else "disabled"

    def scan(self, text: str, policy: PiiPolicy) -> list[SensitiveSpan]:
        spans = find_pii(text)
        for custom in policy.custom_entities:
            spans += [
                SensitiveSpan(custom.name, m.start(), m.end(), 0.95, "custom")
                for m in re.finditer(custom.pattern, text)
                if m.end() > m.start()
            ]
        if self._ner:
            try:
                spans += self._ner.find(text)
                self.ner_status = "ready"
            except Exception as error:
                # Names may be missed, so report it. Every checksum and format check still runs.
                self.ner_status = "unavailable"
                log.warning("ner_unavailable", extra={"error": type(error).__name__})
        return [span for span in spans if span.confidence >= policy.min_confidence]
