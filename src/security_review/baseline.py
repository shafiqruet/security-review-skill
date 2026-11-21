"""Baseline acquisition and the four finding states (§4.7).

A baseline is a set of fingerprints from an earlier review. Comparing on the
fingerprint — not on file and line — is what makes the four states stable when
code moves: ``new`` is absent from the baseline, ``existing`` is present,
``fixed`` is in the baseline but absent now, and ``unknown`` is the honest
answer when no baseline was supplied.

A diff-scoped run without a baseline cannot say anything about change safety, so
it refuses rather than rendering a clean change.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .errors import ConfigError
from .util import atomic_write, sha256_text, utc_now

BASELINE_VERSION = "1"
BASELINE_NAME = "baseline.json"


@dataclass
class Baseline:
    fingerprints: set[str] = field(default_factory=set)
    commit_sha: str | None = None
    created_at: str | None = None
    rule_pack_digest: str | None = None
    source: str | None = None

    def classify(self, fingerprint: str) -> str:
        return "existing" if fingerprint in self.fingerprints else "new"

    def fixed(self, current: Iterable[str]) -> list[str]:
        present = set(current)
        return sorted(self.fingerprints - present)


def baseline_path(config, root: Path) -> Path | None:
    """Resolve ``repo.baseline_ref`` to a baseline file.

    The accepted values are a path, or ``auto`` for the file in the output
    directory. A git ref is not resolved in v0.1.0: the manifest records it, and
    the v0.3.0 stage owns ref-based acquisition.
    """
    value = config.get("repo.baseline_ref")
    if not value:
        return None
    if value == "auto":
        return config.output_dir() / BASELINE_NAME
    candidate = Path(str(value))
    if not candidate.is_absolute():
        # A CLI-supplied baseline is relative to the working directory, as
        # --config and --output-dir are; a config-file value is relative to the
        # repository it describes. Prefer whichever file exists.
        working = Path.cwd() / candidate
        if working.exists():
            return working
        return root / candidate
    return candidate


def load(path: Path | None) -> Baseline | None:
    if path is None or not path.is_file():
        return None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ConfigError("baseline_unreadable", f"{path}: {error}") from error
    if document.get("version") != BASELINE_VERSION:
        raise ConfigError(
            "baseline_version",
            f"{path}: unsupported baseline version {document.get('version')!r}",
        )
    fingerprints = sorted(str(value) for value in document.get("fingerprints", []))
    # A baseline gates the diff-scoped verdict, so a silently edited one is a
    # tampering vector: the recorded digest must match the fingerprint set.
    recorded_digest = document.get("digest")
    if recorded_digest is not None:
        actual_digest = sha256_text("\n".join(fingerprints))
        if actual_digest != recorded_digest:
            raise ConfigError(
                "baseline_digest_mismatch",
                f"{path}: fingerprint digest does not match the recorded set",
            )
    return Baseline(
        fingerprints=set(fingerprints),
        commit_sha=document.get("commit_sha"),
        created_at=document.get("created_at"),
        rule_pack_digest=document.get("rule_pack_digest"),
        source=str(path),
    )


def write(
    findings: list[dict],
    path: Path,
    *,
    commit_sha: str | None = None,
    rule_pack_digest: str | None = None,
) -> Path:
    document = {
        "version": BASELINE_VERSION,
        "created_at": utc_now(),
        "commit_sha": commit_sha,
        "rule_pack_digest": rule_pack_digest,
        "fingerprints": sorted(finding["fingerprint"] for finding in findings),
        "digest": sha256_text(
            "\n".join(sorted(finding["fingerprint"] for finding in findings))
        ),
    }
    atomic_write(path, json.dumps(document, indent=2) + "\n")
    return path


def apply_states(findings: list[dict], baseline: Baseline | None) -> dict[str, Any]:
    """Set ``state`` on every finding and return the state summary."""
    if baseline is None:
        for finding in findings:
            finding["state"] = "unknown"
        return {"new": 0, "existing": 0, "fixed": 0, "unknown": len(findings)}
    counts = {"new": 0, "existing": 0, "fixed": 0, "unknown": 0}
    for finding in findings:
        state = baseline.classify(finding["fingerprint"])
        finding["state"] = state
        counts[state] += 1
    counts["fixed"] = len(baseline.fixed(f["fingerprint"] for f in findings))
    return counts
