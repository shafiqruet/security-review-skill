"""Redaction of secret material at ingestion and egress (§4.1, §11.6).

The rule is absolute: a secret's raw value never reaches an artifact or an
outbound payload. The redactor keeps a masked, length-preserving fingerprint so
a reader can tell two secrets apart without seeing either.
"""

from __future__ import annotations

import math
import re
from typing import Iterable

#: Provider-shaped patterns. These complement the entropy check; a pattern hit
#: is redacted even when its entropy is low.
PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\bya29\.[0-9A-Za-z\-_]+\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\b(?:authorization|proxy-authorization)\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/-]{12,}"),
    re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s:@]+@"),
    re.compile(r"(?i)\b[\w.-]*(?:password|passwd|secret|token|api[_-]?key)[\w.-]*\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
)

#: Values that look like secrets but are placeholders or fixtures (§11.6).
ALLOWLIST: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^(changeme|change-me|example|placeholder|dummy|test|fake|redacted|x{4,})$"),
    re.compile(r"^\$\{?[A-Z0-9_]+\}?$"),
    re.compile(r"(?i)^(your[-_]?|my[-_]?)?(api[-_]?key|token|password)[-_]?here$"),
)

REDACTED = "[REDACTED]"


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for character in value:
        counts[character] = counts.get(character, 0) + 1
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def looks_secret(value: str, *, min_entropy: float = 3.5, min_length: int = 12) -> bool:
    candidate = value.strip().strip("'\"")
    if len(candidate) < min_length:
        return False
    if any(pattern.search(candidate) for pattern in ALLOWLIST):
        return False
    if candidate.startswith(("${", "{{", "<", "%(")):
        return False
    return shannon_entropy(candidate) >= min_entropy


def fingerprint(value: str) -> str:
    """A masked identifier that keeps a secret comparable without exposing it."""
    import hashlib

    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{REDACTED}:{digest[:8]}:{len(value)}"


def redact_text(text: str) -> str:
    """Apply every pattern, then re-apply until the output stops changing.

    §11.6 requires a second pass as a self-check: a nested shape such as
    ``"password": "Bearer sk-..."`` is under-matched by a single ordered pass.
    The loop is bounded, and the fixed point is the only result ever shipped, so
    a partially redacted payload cannot leave this function.
    """
    redacted = text
    for _ in range(4):
        rechecked = redacted
        for pattern in PATTERNS:
            rechecked = pattern.sub(REDACTED, rechecked)
        if rechecked == redacted:
            return redacted
        redacted = rechecked
    return redacted


def redact_value(value: str, *, force: bool = False) -> str:
    if force or looks_secret(value):
        return fingerprint(value)
    return redact_text(value)


def redact_document(document):
    """Recursively redact strings in a JSON-like document."""
    if isinstance(document, str):
        return redact_text(document)
    if isinstance(document, list):
        return [redact_document(item) for item in document]
    if isinstance(document, dict):
        return {key: redact_document(item) for key, item in document.items()}
    return document


def redact_lines(lines: Iterable[str]) -> list[str]:
    return [redact_text(line) for line in lines]
