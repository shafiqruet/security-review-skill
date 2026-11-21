"""Locating the skill bundle and its shipped contracts.

The CLI is installed separately from the skill directory (§14.2), so every
lookup goes through :func:`skill_dir` rather than a relative path from a source
file. Deployment order:

1. ``SR_SKILL_DIR`` — an operator override, used by CI and by a container.
2. The plugin layout of this repository (a source check-out).
3. The installed data directory ``<prefix>/share/security-review/skill``.
"""

from __future__ import annotations

import os
from pathlib import Path

from .errors import ConfigError


def _candidates() -> list[Path]:
    override = os.environ.get("SR_SKILL_DIR")
    found: list[Path] = []
    if override:
        found.append(Path(override))
    here = Path(__file__).resolve()
    # src/security_review/paths.py -> repository root (source check-out).
    if len(here.parents) >= 3:
        found.append(
            here.parents[2]
            / "plugins"
            / "security-review"
            / "skills"
            / "security-review"
        )
    # The wheel carries the bundle at security_review/_skill (setup.py runs
    # tools/sync_skill_assets.py before build_py).
    found.append(here.parent / "_skill")
    prefix = Path(os.environ.get("SR_PREFIX", here.parents[2]))
    found.append(prefix / "share" / "security-review" / "skill")
    return found


def skill_dir() -> Path:
    """Return the skill root that holds ``SKILL.md``, ``rules/`` and ``schemas/``."""
    for candidate in _candidates():
        if (candidate / "SKILL.md").is_file():
            return candidate
    raise ConfigError(
        "skill_dir_missing",
        "cannot locate the security-review skill bundle; set SR_SKILL_DIR",
    )


def schema_dir() -> Path:
    return skill_dir() / "schemas"


def rules_dir() -> Path:
    return skill_dir() / "rules"


def references_dir() -> Path:
    return skill_dir() / "references"


def templates_dir() -> Path:
    return skill_dir() / "assets"
