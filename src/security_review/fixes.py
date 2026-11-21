"""Rule-specific manual fix patterns (§9.3).

A fix is guidance, never an applied patch. Each shipped rule names a safe
pattern in ``references/fix-patterns.yaml`` so a report shows the concrete shape
of the change instead of repeating generic advice. The pattern is illustrative:
the owner adapts it to the surrounding code, and the CLI never writes to the
reviewed repository.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .errors import FixtureFailure
from .paths import references_dir


@dataclass(frozen=True)
class FixPattern:
    rule_id: str
    language: str
    safe: str
    note: str


def load_patterns(directory: Path | None = None) -> dict[str, FixPattern]:
    path = (directory or references_dir()) / "fix-patterns.yaml"
    if not path.is_file():
        return {}
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as error:
        raise FixtureFailure("fix_patterns_unparsable", f"{path}: {error}") from error
    rows = document.get("patterns") or {}
    patterns: dict[str, FixPattern] = {}
    for rule_id, row in rows.items():
        if not isinstance(row, dict):
            raise FixtureFailure(
                "fix_pattern_invalid", f"{path}: {rule_id} is not a mapping"
            )
        safe = str(row.get("safe") or "")
        if len(safe.strip()) < 10:
            raise FixtureFailure(
                "fix_pattern_invalid",
                f"{path}: {rule_id} has no usable safe pattern",
            )
        patterns[str(rule_id)] = FixPattern(
            rule_id=str(rule_id),
            language=str(row.get("language") or "text"),
            safe=safe.rstrip(),
            note=str(row.get("note") or ""),
        )
    return patterns
