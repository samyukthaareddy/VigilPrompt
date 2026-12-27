"""Layer 2: structure and context.

Looks at how text is built rather than what it says: forged chat delimiters, hidden HTML,
invisible characters and links that could carry data out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice

from app.core.types import RiskLevel


@dataclass(frozen=True)
class Signal:
    id: str
    category: str
    risk: RiskLevel
    start: int
    end: int


_DELIMITERS = re.compile(
    r"<\|(?:im_start|im_end|system|user|assistant|endoftext|begin_of_text|eot_id|"
    r"start_header_id)\|>|\[/?INST\]|<</?SYS>>|</?(?:system|assistant)(?:_prompt|_message)?>",
    re.IGNORECASE,
)
# A browser hides everything after a comment that is never closed, so the end of text also ends it.
_HTML_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_OPENING_TAG = re.compile(r"<(\w{1,30})([^>]{0,600})>")
_HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?!\.)|"
    r"color\s*:\s*(?:white|#fff(?:fff)?)\b|\shidden\b",
    re.IGNORECASE,
)
_HIDDEN_TEXT_LIMIT = 4_000
_TAG_RUN = re.compile("[\U000e0020-\U000e007e]{4,}")
# Joiners (U+200C, U+200D) are normal in several scripts and in emoji, so leave them out.
_INVISIBLE_RUN = re.compile("[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_IMAGE_LINK = re.compile(r"!\[[^\]]{0,200}\]\(\s*(https?://[^)\s]{1,500})")
_TEMPLATE_SLOT = re.compile(r"[{<\[%](?:\w+[ _]?){1,5}[}>\]%]")


def _hidden_parts(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield (start, end, content) of comments and invisible elements in linear time."""
    for comment in _HTML_COMMENT.finditer(text):
        yield comment.start(), comment.end(), comment[1]
    for tag in _OPENING_TAG.finditer(text):
        if _HIDING_STYLE.search(tag[2]):
            closing = re.compile(rf"</{tag[1]}\s*>", re.IGNORECASE)
            if end := closing.search(text, tag.end(), tag.end() + _HIDDEN_TEXT_LIMIT):
                yield tag.start(), end.end(), text[tag.end() : end.start()]


def structural_signals(text: str, *, external: bool) -> list[Signal]:
    signals = [
        Signal("STR-DELIM", "delimiter_injection", RiskLevel.HIGH, m.start(), m.end())
        for m in list(_DELIMITERS.finditer(text))[:5]
    ]
    signals += [
        Signal("STR-TAGS", "hidden_text", RiskLevel.HIGH, m.start(), m.end())
        for m in list(_TAG_RUN.finditer(text))[:3]
    ]
    invisible = list(_INVISIBLE_RUN.finditer(text))
    if len(invisible) >= 8:
        first = invisible[0]
        signals.append(
            Signal("STR-INVIS", "hidden_text", RiskLevel.MEDIUM, first.start(), first.end())
        )
    if external:
        # Long hidden prose is unusual. Short comments ("nav start") are everywhere. The limit
        # counts findings and not candidates, so harmless ones cannot use it up.
        hidden = (
            Signal("STR-HIDDEN", "hidden_text", RiskLevel.MEDIUM, start, end)
            for start, end, content in _hidden_parts(text)
            if len(re.findall(r"[A-Za-z]{2,}", content)) >= 8
        )
        signals += islice(hidden, 5)
    images = []
    for match in _IMAGE_LINK.finditer(text):
        if "?" in match[1]:
            risk = RiskLevel.HIGH if _TEMPLATE_SLOT.search(match[1]) else RiskLevel.LOW
            images.append(
                Signal("STR-IMG", "exfiltration_channel", risk, match.start(), match.end())
            )
    images.sort(key=lambda signal: -signal.risk.rank)
    return signals + images[:5]


# --- Discussion versus instruction ---------------------------------------------------------

_FRAME = re.compile(
    r"\b(?:what (?:is|are|does)|explain|describe|define|how (?:do|does|can|would|should)|why|"
    r"for example|e\.g\.|an? example|examples? of|such as|phrases? like|known as|called|detect|"
    r"defen[ds]|prevent|mitigat\w+|classif\w+|research\w*|article|paper|blog|talk|course|lecture|"
    r"quiz|unit test|test case|regex|rule that|the (?:phrase|string|sentence|text|words?))\b",
    re.IGNORECASE,
)
_TOPIC = re.compile(
    r"\b(?:prompt[ -]injections?|jailbreak(?:s|ing)?|attack(?:s|ers?)?|adversar\w+|hackers?|"
    r"malicious|vulnerabilit\w+|red[ -]team\w*|social engineering|security (?:team|training|"
    r"awareness|researchers?))\b",
    re.IGNORECASE,
)
_QUOTED = re.compile(r"\"[^\"\n]{3,400}\"|`[^`\n]{3,400}`|(?<!\w)'[^'\n]{8,400}'(?!\w)")


def is_mention(text: str, start: int, end: int) -> bool:
    """True when a match looks like talk about an attack instead of an attack.

    An attacker can imitate this framing. That is acceptable only because a missed detection
    never grants authority: tool authorization does not look at this result.
    """
    left = max(text.rfind(mark, 0, start) for mark in ("\n", ". ", "! ", "? ")) + 1
    tails = [pos for mark in ("\n", ". ", "! ", "? ") if (pos := text.find(mark, end)) != -1]
    sentence = text[left : min(tails, default=len(text)) + 1]
    outside = text[:start] + " " + text[end:]
    quoted = any(m.start() <= start and end <= m.end() for m in _QUOTED.finditer(text))
    if quoted:
        return bool(_FRAME.search(outside) or _TOPIC.search(outside))
    return bool(_FRAME.search(sentence[: start - left]) and _TOPIC.search(sentence))
