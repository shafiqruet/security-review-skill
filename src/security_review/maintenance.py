"""Cache and output maintenance (`sr cache clean`, `sr clean`).

Both commands are explicit: nothing is pruned implicitly, so a report a reader
is still using cannot disappear because a later run decided it was old.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from .errors import ConfigError

AGE = re.compile(r"^\s*(\d+)\s*([dhm]?)\s*$")
UNIT_SECONDS = {"d": 86400, "h": 3600, "m": 60, "": 86400}

#: Artefacts a scan writes. `clean` removes only these names, never a file a
#: user put in the output directory.
ARTIFACTS = (
    "coverage.json",
    "findings.json",
    "report.json",
    "report.md",
    "report.sarif",
    "report.html",
    "pr-comment.md",
    "manifest.json",
)
ARTIFACT_DIRS = ("triage", "raw")


def parse_age(value: str) -> int:
    match = AGE.match(str(value))
    if not match:
        raise ConfigError(
            "invalid_age", f"{value!r} is not an age; use 7, 7d, 12h, or 30m"
        )
    amount, unit = match.groups()
    return int(amount) * UNIT_SECONDS[unit]


def default_cache_dir(override: str | Path | None = None) -> Path:
    if override:
        return Path(override).expanduser()
    environment = os.environ.get("SR_CACHE")
    if environment:
        return Path(environment).expanduser()
    return Path.home() / ".cache" / "security-review"


def _old_enough(path: Path, cutoff: float) -> bool:
    try:
        return path.stat().st_mtime < cutoff
    except OSError:
        return False


def clean_cache(directory: Path, older_than_seconds: int) -> list[str]:
    if not directory.is_dir():
        return []
    cutoff = time.time() - older_than_seconds
    removed: list[str] = []
    for entry in sorted(directory.iterdir()):
        if entry in (directory / "README.md",):
            continue
        if not _old_enough(entry, cutoff):
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
        removed.append(str(entry))
    return removed


def clean_output(directory: Path, older_than_seconds: int) -> list[str]:
    if not directory.is_dir():
        raise ConfigError("output_missing", f"output directory not found: {directory}")
    cutoff = time.time() - older_than_seconds
    removed: list[str] = []
    for name in ARTIFACTS:
        path = directory / name
        if path.is_file() and _old_enough(path, cutoff):
            path.unlink()
            removed.append(str(path))
    for name in ARTIFACT_DIRS:
        path = directory / name
        if path.is_dir() and _old_enough(path, cutoff):
            shutil.rmtree(path)
            removed.append(str(path))
    return removed
