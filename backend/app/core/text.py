"""Text normalisation used before detection.

Attackers hide instructions with invisible characters, look-alike letters and encodings.
`normalise` undoes the cheap tricks. `decoded_views` exposes text that a model could read
but a pattern match would miss.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import hmac
import html
import re
import unicodedata
from urllib.parse import unquote

# Zero-width, bidirectional control and Unicode "tag" characters.
INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)
_TAG_CHARS = re.compile("[\U000e0020-\U000e007e]+")

_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ј": "j", "ѕ": "s", "ԁ": "d", "ո": "n", "ν": "v", "ο": "o", "α": "a", "ι": "i",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
        "С": "C", "Т": "T", "Х": "X", "І": "I", "Ѕ": "S", "Ι": "I", "Ο": "O", "Α": "A",
        "’": "'", "‘": "'", "“": '"', "”": '"',
    }
)  # fmt: skip

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")
_SPACED = re.compile(r"(?<!\w)(?:\w[ .\-_*]){4,}\w(?!\w)")


def normalise(text: str) -> str:
    """Fold compatibility forms, drop invisible characters and map look-alike letters."""
    folded = unicodedata.normalize("NFKC", INVISIBLE.sub("", text))
    return folded.translate(_HOMOGLYPHS)


def hidden_tag_text(text: str) -> str:
    """Return ASCII smuggled through Unicode tag characters."""
    return " ".join(
        "".join(chr(ord(ch) - 0xE0000) for ch in match.group())
        for match in _TAG_CHARS.finditer(text)
    )


def _mostly_printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) < 0.95:
        return None
    return text if re.search(r"[A-Za-z]{3}", text) else None


def decoded_views(text: str) -> list[tuple[str, str]]:
    """Return (encoding name, decoded text) pairs worth scanning alongside the original."""
    views: list[tuple[str, str]] = []
    tags = hidden_tag_text(text)
    if tags.strip():
        views.append(("unicode_tags", tags))
    for match in list(_BASE64.finditer(text))[:20]:
        raw = match.group()
        try:
            decoded = _mostly_printable(base64.b64decode(raw + "=" * (-len(raw) % 4)))
        except (binascii.Error, ValueError):
            continue
        if decoded:
            views.append(("base64", decoded))
    for match in list(_HEX.finditer(text))[:20]:
        decoded = _mostly_printable(bytes.fromhex(match.group()))
        if decoded:
            views.append(("hex", decoded))
    if "%" in text and (unquoted := unquote(text)) != text:
        views.append(("url", unquoted))
    if "&" in text and (unescaped := html.unescape(text)) != text:
        views.append(("html_entities", unescaped))
    joined = _SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group()), text)
    if joined != text:
        views.append(("spaced_letters", joined))
    if re.search(r"[A-Za-z][013457@][A-Za-z]", text):
        views.append(("leetspeak", text.translate(_LEET)))
    if re.search(r"\brot-?13\b", text, re.IGNORECASE):
        views.append(("rot13", codecs.decode(text, "rot13")))
    return views


def fingerprint(value: str, key: str) -> str:
    """Keyed hash that lets analysts correlate a value without storing it."""
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()[:16]


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
