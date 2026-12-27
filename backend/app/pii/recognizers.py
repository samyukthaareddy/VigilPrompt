"""Deterministic recognizers for personal data.

Where an identifier has a checksum the recognizer verifies it, which removes most look-alikes.
Where it does not, the recognizer needs a nearby context word or a distinctive format.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, replace

ENTITY_TYPES = (
    "EMAIL",
    "PHONE",
    "PERSON",
    "ADDRESS",
    "GOVERNMENT_ID",
    "BANK_ACCOUNT",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "DATE_OF_BIRTH",
)


@dataclass(frozen=True)
class SensitiveSpan:
    entity: str
    start: int
    end: int
    confidence: float
    method: str


def luhn_valid(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def iban_valid(value: str) -> bool:
    compact = re.sub(r"\s", "", value).upper()
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)  # fmt: skip
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)  # fmt: skip


def verhoeff_valid(value: str) -> bool:
    """Checksum used by Indian Aadhaar numbers."""
    checksum = 0
    for index, digit in enumerate(reversed([int(ch) for ch in value if ch.isdigit()])):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[index % 8][digit]]
    return checksum == 0


def _ip_valid(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_unspecified or address.is_loopback)


def _ssn_valid(value: str) -> bool:
    area, group, serial = re.split(r"[- ]", value)
    return area not in {"000", "666"} and area < "900" and group != "00" and serial != "0000"


def _phone_valid(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return 8 <= len(digits) <= 15 and len(set(digits)) > 2


@dataclass(frozen=True)
class Recognizer:
    entity: str
    name: str
    pattern: re.Pattern[str]
    confidence: float
    validate: Callable[[str], bool] | None = None
    # When set, one of these words must appear shortly before the match.
    context: re.Pattern[str] | None = None


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]{0,9}"
_DATE = (
    r"(?:\d{1,2}[/.\-]\d{1,2}[/.\-](?:19|20)?\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}|"
    rf"\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH},?\s+(?:19|20)\d{{2}}|"
    rf"{_MONTH}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{{2}})"
)
_STREET = (
    r"(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|square|sq|"
    r"terrace|way|place|pl|parkway|pkwy|highway|hwy|nagar|marg|colony)"
)

RECOGNIZERS: tuple[Recognizer, ...] = (
    Recognizer(
        "EMAIL", "email",
        _compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,5}[a-z]{2,24}(?![\w-])"), 0.99,
    ),
    Recognizer(
        "EMAIL", "email_obfuscated",
        _compile(
            r"(?<![\w.+-])[\w.+-]{2,64}\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*[\w-]{2,63}"
            r"(?:\s*(?:[\[\(\{<]\s*dot\s*[\]\)\}>]|\.)\s*[a-z]{2,24}){1,3}(?!\w)"
        ), 0.9,
    ),
    Recognizer(
        "EMAIL", "email_spoken",
        _compile(r"\b[\w.+-]{2,64}\s+at\s+[\w-]{2,63}\s+dot\s+(?:com|org|net|edu|io|co|in|uk|de)\b"),
        0.8,
    ),
    Recognizer(
        "CREDIT_CARD", "card_luhn",
        _compile(r"(?<![\w-])(?:\d[ \-.]?){12,18}\d(?![\w-])"), 0.97, luhn_valid,
    ),
    Recognizer(
        "BANK_ACCOUNT", "iban",
        _compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), 0.97, iban_valid,
    ),
    Recognizer(
        "BANK_ACCOUNT", "account_number_context",
        _compile(r"(?<![\w-])\d(?:[ -]?\d){7,17}(?![\w-])"), 0.8,
        context=_compile(
            r"\b(?:account|acct|a/c|iban|routing|sort code|konto|cuenta)\b"
            r"(?:\s*(?:number|no|num|nummer|n[uú]mero|is|was|ending|de))*\W{0,6}$"
        ),
    ),
    Recognizer(
        "BANK_ACCOUNT", "ifsc", _compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), 0.7,
        context=_compile(r"\b(?:ifsc|bank|branch)\b.{0,20}$"),
    ),
    Recognizer(
        "GOVERNMENT_ID", "us_ssn",
        _compile(r"(?<![\w-])\d{3}([- ])\d{2}\1\d{4}(?![\w-])"), 0.9, _ssn_valid,
    ),
    Recognizer(
        "GOVERNMENT_ID", "us_ssn_context", _compile(r"(?<![\w-])\d{9}(?![\w-])"), 0.85,
        context=_compile(r"\b(?:ssn|social security)\b(?:\s*(?:number|no|is))*\W{0,6}$"),
    ),
    Recognizer(
        "GOVERNMENT_ID", "in_aadhaar",
        _compile(r"(?<![\w-])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![\w-])"), 0.9, verhoeff_valid,
    ),
    Recognizer(
        "GOVERNMENT_ID", "in_pan",
        re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b"), 0.9,
    ),
    Recognizer(
        "GOVERNMENT_ID", "uk_nino",
        _compile(r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?"
                 r"\d{2} ?[A-D]\b"), 0.9,
    ),
    Recognizer(
        "GOVERNMENT_ID", "document_context", _compile(r"\b(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}\b"), 0.8,
        context=_compile(
            r"\b(?:passport|driver'?s? licen[cs]e|licen[cs]e number|national id|aadhaar|"
            r"reisepass|pasaporte|dni)\b(?:\s*(?:number|no|num|id|is|nummer|n[uú]mero))*\W{0,6}$"
        ),
    ),
    Recognizer(
        "DATE_OF_BIRTH", "dob_context", _compile(_DATE), 0.92,
        context=_compile(
            r"\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|birthday|born(?: on)?|geboren(?: am)?|"
            r"fecha de nacimiento|n[eé]e? le)\b(?:\s*(?:is|was))?\W{0,6}$"
        ),
    ),
    Recognizer(
        "IP_ADDRESS", "ipv4",
        _compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)"), 0.9, _ip_valid,
    ),
    Recognizer(
        "IP_ADDRESS", "ipv6",
        _compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{1,4}(?![\w:])"), 0.9, _ip_valid,
    ),
    Recognizer(
        "PHONE", "phone_international",
        _compile(r"(?<![\w+])\+\d{1,3}[ .\-]?(?:\(\d{1,5}\)[ .\-]?)?\d(?:[ .\-]?\d){6,12}(?!\w)"),
        0.93, _phone_valid,
    ),
    Recognizer(
        "PHONE", "phone_north_america",
        _compile(r"(?<![\w-])(?:\(\d{3}\) ?|\d{3}[-. ])\d{3}[-. ]\d{4}(?![\w-])"), 0.85, _phone_valid,
    ),
    Recognizer(
        # Ten digits written in pairs, as in France: 01 23 45 67 89.
        "PHONE", "phone_paired",
        _compile(r"(?<![\w-])(?<!\d[ .])0[1-9](?:([ .-])\d{2})(?:\1\d{2}){3}(?![\w-])(?![ .]\d)"),
        0.8, _phone_valid,
    ),
    Recognizer(
        "PHONE", "phone_context", _compile(r"(?<![\w-])\d(?:[ .\-]?\d){7,13}(?![\w-])"), 0.85,
        _phone_valid,
        _compile(
            r"\b(?:phone|tel|telephone|mobile|cell|whatsapp|call(?: me)?(?: on| at)?|contact|"
            r"telefon|tel[eé]fono|t[eé]l[eé]phone)\b(?:\s*(?:number|no|is))*\W{0,6}$"
        ),
    ),
    Recognizer(
        "ADDRESS", "street_address",
        re.compile(
            rf"\b\d{{1,5}}[A-Za-z]?,?\s+(?:[A-Z][\w'.-]*\s+){{1,4}}(?i:{_STREET})\b\.?"
            r"(?:,?\s+(?:Apt|Suite|Unit|Flat|Floor|#)\.?\s*\w+)?"
            r"(?:,\s*[A-Z][a-z][\w'-]*(?:\s[A-Z][a-z][\w'-]*){0,2}){0,2}"
            r"(?:,?\s+[A-Z]{2}\b)?(?:\s+\d{5}(?:-\d{4})?\b)?"
        ), 0.85,
    ),
    Recognizer(
        "ADDRESS", "uk_postcode",
        re.compile(r"\b[A-Z]{1,2}\d[A-Z\d]? \d[A-Z]{2}\b"), 0.75,
    ),
    Recognizer(
        "PERSON", "name_with_title",
        re.compile(
            r"\b(?:Mr|Mrs|Ms|Mx|Dr|Prof|Herr|Frau|Sr|Sra|Shri|Smt)\.?\s+[A-Z][\w'’-]+"
            r"(?:\s+[A-Z][\w'’-]+){0,2}"
        ), 0.85,
    ),
    Recognizer(
        "PERSON", "name_with_label",
        re.compile(
            r"(?<=[Nn]ame: )[A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3}|"
            r"(?<=[Mm]y name is )[A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,3}"
        ), 0.88,
    ),
)  # fmt: skip


def find_pii(text: str) -> list[SensitiveSpan]:
    spans: list[SensitiveSpan] = []
    for recognizer in RECOGNIZERS:
        for match in recognizer.pattern.finditer(text):
            if recognizer.validate and not recognizer.validate(match.group()):
                continue
            if recognizer.context:
                before = text[max(0, match.start() - 60) : match.start()]
                if not recognizer.context.search(before):
                    continue
            spans.append(
                SensitiveSpan(
                    recognizer.entity,
                    match.start(),
                    match.end(),
                    recognizer.confidence,
                    f"pattern:{recognizer.name}",
                )
            )
    return spans


def resolve_overlaps(spans: list[SensitiveSpan]) -> list[SensitiveSpan]:
    """Merge overlapping spans under the most confident label.

    The merged span covers all of them. Keeping only the winner would leave the tail of a
    longer, less confident match unredacted.
    """
    merged: list[SensitiveSpan] = []
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            # A credential keeps its label: "app:pw@host.example" is not just an email address.
            best = max(
                last,
                span,
                key=lambda s: (s.method.startswith("secret:"), s.confidence, s.end - s.start),
            )
            merged[-1] = replace(best, start=last.start, end=max(last.end, span.end))
        else:
            merged.append(span)
    return merged
