#!/usr/bin/env python3
"""Copy the model-visible skill bundle into the Python package for a wheel.

The skill directory and the Python package are deliberately separate in the
source tree (§14.2): the model reads the skill root, and the package is
installed separately. A wheel, however, has to carry both, so ``build_py`` runs
this sync first and the package ships the bundle at
``security_review/_skill``. ``paths.skill_dir`` prefers the source-checkout
layout when it exists, so a developer never runs a stale copy.

The generated directory is gitignored; run this only through the build.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "plugins" / "security-review" / "skills" / "security-review"
TARGET = ROOT / "src" / "security_review" / "_skill"
FIXTURE_SOURCE = ROOT / "tests" / "fixtures"
FIXTURE_TARGET = ROOT / "src" / "security_review" / "_fixtures"
CONTRACT_SOURCE = ROOT / "tests" / "contract"
CONTRACT_TARGET = FIXTURE_TARGET / "contract"


def _copy(source: Path, target: Path, label: str) -> None:
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(
        source,
        target,
        ignore=shutil.ignore_patterns(
            "__pycache__", "*.pyc", ".DS_Store", ".sr-*", ".security-review*"
        ),
    )
    files = sum(1 for path in target.rglob("*") if path.is_file())
    print(f"synced {label} ({files} files) -> {target}", file=sys.stderr)


def sync(verbose: bool = False) -> Path:
    if not (SOURCE / "SKILL.md").is_file():
        raise SystemExit(f"skill bundle not found at {SOURCE}")
    _copy(SOURCE, TARGET, "skill bundle")
    # `sr selftest` runs the bundled rule fixtures, so they ship with the wheel
    # even though they stay outside the model-visible skill directory.
    if FIXTURE_SOURCE.is_dir():
        _copy(FIXTURE_SOURCE, FIXTURE_TARGET, "rule fixtures")
    # `sr demo` replays this recorded scanner output so a fresh install can
    # produce a complete report without any scanner binary.
    if CONTRACT_SOURCE.is_dir():
        _copy(CONTRACT_SOURCE, CONTRACT_TARGET, "recorded contracts")
    return TARGET


if __name__ == "__main__":
    sync(verbose=True)
