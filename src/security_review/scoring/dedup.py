"""Deduplication by fingerprint (§8.5).

Fingerprint inputs, in order: ``rule_family | normalized_path |
normalized_sink | source_category | category``. Line numbers are deliberately
absent, which is what makes the fingerprint stable across a file move and a
scanner rename. Two findings merge only when all five inputs match; merging by
file and line alone is the defect the plan calls out by name.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("http_parameter", re.compile(r"\b(request\.(args|form|values|json|GET|POST)|req\.(query|body|params)|r\.URL\.Query)\b")),
    ("header", re.compile(r"\b(request\.headers|req\.headers|get_header)\b")),
    ("body", re.compile(r"\b(request\.data|request\.body|req\.body|request\.json)\b")),
    ("path", re.compile(r"\b(request\.path|req\.path|path_params|url_path)\b")),
    ("env", re.compile(r"\b(os\.environ|process\.env|os\.getenv)\b")),
    ("file", re.compile(r"\b(open\(|read_text|read_bytes|FileInputStream)\b")),
    ("database", re.compile(r"\b(cursor\.|execute\(|find\(|query\()\b")),
)

CALLEE = re.compile(r"([A-Za-z_][\w.]*)\s*\(")


@dataclass(frozen=True)
class FingerprintInputs:
    rule_family: str
    path: str
    sink: str
    source_category: str
    category: str

    def canonical(self) -> str:
        path = self.path.replace("\\", "/")
        return "|".join(
            [
                self.rule_family,
                path,
                self.sink or "file",
                self.source_category,
                self.category,
            ]
        )


def fingerprint(inputs: FingerprintInputs) -> str:
    return hashlib.sha256(inputs.canonical().encode("utf-8")).hexdigest()


def infer_source_category(snippet: str) -> str:
    for name, pattern in SOURCE_PATTERNS:
        if pattern.search(snippet):
            return name
    return "internal"


def infer_sink(snippet: str, declared: Iterable[str] = ()) -> str:
    """Pick the deepest qualified callee in the snippet, or a declared sink."""
    for sink in declared:
        if sink in snippet:
            return sink
    callees = [match.group(1) for match in CALLEE.finditer(snippet)]
    if callees:
        return callees[-1]
    return "file"


def rule_family(category: str) -> str:
    """The weakness class, so one sink groups across languages and rules."""
    return category


def merge_targets(findings: Iterable[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for finding in findings:
        grouped.setdefault(finding["fingerprint"], []).append(finding)
    return grouped


#: Severity bands are ordered by the rubric, so a divergence of more than one
#: band is detectable without a score comparison.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def severity_gap(left: str, right: str) -> int:
    try:
        return abs(SEVERITY_ORDER.index(left) - SEVERITY_ORDER.index(right))
    except ValueError:
        return 0
