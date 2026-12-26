"""Deterministic detection of credentials."""

from __future__ import annotations

import math
import re
from collections import Counter

from app.pii.recognizers import SensitiveSpan

SECRET_TYPES = ("API_KEY", "ACCESS_TOKEN", "PASSWORD", "PRIVATE_KEY", "CONNECTION_STRING")

_KNOWN: tuple[tuple[str, str, str], ...] = (
    (
        "PRIVATE_KEY",
        "pem",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    ),
    ("API_KEY", "aws_access_key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("API_KEY", "prefixed_key", r"\b(?:sk|pk|rk)[-_](?:[a-z]+[-_])*[A-Za-z0-9_-]{16,}\b"),
    ("API_KEY", "google_api_key", r"\bAIza[A-Za-z0-9_-]{35}"),
    ("ACCESS_TOKEN", "github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{40,})\b"),
    ("ACCESS_TOKEN", "gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("ACCESS_TOKEN", "slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("ACCESS_TOKEN", "jwt", r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"),
    ("ACCESS_TOKEN", "bearer", r"(?i:\bbearer\s+)[A-Za-z0-9._~+/-]{20,}=*"),
    ("CONNECTION_STRING", "url_credentials", r"\b[a-z][a-z0-9+.-]{2,20}://[^\s:/@]{1,80}:[^\s@/]{1,120}@[^\s]+"),
)  # fmt: skip
_PATTERNS = [(entity, name, re.compile(pattern)) for entity, name, pattern in _KNOWN]

_ASSIGNED = re.compile(
    r"\b(?P<label>pass(?:word|wd|phrase|code)|pwd|api[ _-]?key|secret(?:[ _-]?key)?|"
    r"client[ _-]?secret|access[ _-]?token|auth[ _-]?token|credentials?)\b"
    r"(?:\s*[\"']?\s*(?::=|[:=])\s*|\s+is\s+)[\"'`]?(?P<value>[^\s\"'`,;]{6,200})",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(
    r"^(?:<.*>|\[.*\]|\{.*\}|\$\{?\w+\}?|x+|\*+|\.+|your[_-].*|example.*|changeme|placeholder|"
    r"redacted|none|null|true|false|required|optional|incorrect|expired|invalid|missing|"
    r"stored|wrong|correct|secure|encrypted|hashed|protected|managed|rotated|strong|weak)\W*$",
    re.IGNORECASE,
)


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def find_secrets(text: str) -> list[SensitiveSpan]:
    spans = [
        SensitiveSpan(entity, match.start(), match.end(), 0.98, f"secret:{name}")
        for entity, name, pattern in _PATTERNS
        for match in pattern.finditer(text)
    ]
    for match in _ASSIGNED.finditer(text):
        value = match["value"].rstrip(".")
        # "password is required" is prose. A real value mixes classes or looks random.
        mixed = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]")) >= 2
        if _PLACEHOLDER.match(value) or not (mixed or _entropy(value) > 3.3):
            continue
        entity = (
            "PASSWORD" if match["label"].lower().startswith(("pass", "pwd", "cred")) else "API_KEY"
        )
        start = match.start("value")
        spans.append(SensitiveSpan(entity, start, start + len(value), 0.9, "secret:assignment"))
    return spans
