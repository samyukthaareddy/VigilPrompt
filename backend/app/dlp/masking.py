"""Masking for anything that gets stored, logged or shown as evidence.

Uses deterministic recognizers only, so it works when the NER model is unavailable.
"""

from __future__ import annotations

import re
from typing import Any

from app.core.text import INVISIBLE
from app.dlp.secrets import find_secrets
from app.pii.recognizers import SensitiveSpan, find_pii, resolve_overlaps

# Full-width ASCII, used to slip "ｊｏｅ＠ｅｘａｍｐｌｅ．ｃｏｍ" past pattern matching.
_FULL_WIDTH = {code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)}
_SPLIT_BY_INVISIBLE = re.compile(rf"(?<=[\x21-\x7e])(?:{INVISIBLE.pattern})+(?=[\x21-\x7e])")


def clean_for_scanning(text: str) -> str:
    """Remove tricks that split identifiers. Leaves joiners in other scripts and emoji alone."""
    return _SPLIT_BY_INVISIBLE.sub("", text.translate(_FULL_WIDTH))


def sensitive_spans(text: str) -> list[SensitiveSpan]:
    return resolve_overlaps(find_secrets(text) + find_pii(text))


def replace_spans(text: str, spans: list[SensitiveSpan]) -> str:
    parts, cursor = [], 0
    for span in spans:
        parts += [text[cursor : span.start], f"[{span.entity}]"]
        cursor = span.end
    return "".join([*parts, text[cursor:]])


def mask_text(text: str, limit: int | None = None) -> str:
    cleaned = clean_for_scanning(text)
    masked = replace_spans(cleaned, sensitive_spans(cleaned))
    if limit is not None and len(masked) > limit:
        return masked[:limit] + "…"
    return masked


def mask_value(value: Any) -> Any:
    """Mask every string inside a JSON-like value, including dictionary keys."""
    if isinstance(value, str):
        return mask_text(value, 500)
    if isinstance(value, dict):
        return {mask_text(str(key), 100): mask_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [mask_value(item) for item in value]
    if isinstance(value, int | float) and not isinstance(value, bool):
        # A card or account number sent as a number is still a card or account number.
        return mask_text(str(value)) if len(str(value)) >= 9 else value
    return value


def masked_excerpt(text: str, start: int, end: int, spans: list[SensitiveSpan]) -> str:
    """Cut a window around a match without cutting through a sensitive value."""
    left, right = max(0, start - 30), min(len(text), end + 30, start + 200)
    for span in spans:
        if span.start < left < span.end:
            left = span.start
        if span.start < right < span.end:
            right = span.end
    window = [
        SensitiveSpan(s.entity, s.start - left, s.end - left, s.confidence, s.method)
        for s in spans
        if s.start >= left and s.end <= right
    ]
    return " ".join(replace_spans(text[left:right], window).split())
