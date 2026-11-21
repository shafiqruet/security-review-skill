"""Grype adapter: vulnerable dependencies (§5.4, §7.5).

Grype reports package identity and advisory identity. Both are kept: the purl
feeds deduplication and the advisory ID lets a reader open the source record.
A stale database blocks SCA rather than reporting an empty, falsely clean set
(§5.11).
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from .base import Adapter, AdapterResult, envelope

SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "negligible": "info",
    "unknown": "unknown",
}


class GrypeAdapter(Adapter):
    name = "grype"
    binary = "grype"
    minimum_series = "0.85"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        if not self.available():
            return self.missing()
        settings = config.get("scanners.sca", {})
        if settings.get("enabled") is False:
            return AdapterResult(scanner=self.name, skipped_reason="disabled in config")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            report = Path(handle.name)
        command = [self.binary, f"dir:{repo}", "--output", "json", "--file", str(report), "--quiet"]
        completed = self._execute(command, repo, 300)
        if not report.is_file():
            raise AdapterError(
                "scanner_output_missing",
                f"grype produced no report (exit {completed.returncode})",
            )
        result = self.parse_file(report, "0000000000000000")
        result.scanner_version = self.version()
        result.command = command
        report.unlink(missing_ok=True)
        if _database_stale():
            result.errors.append(
                {
                    "stage": "analyze",
                    "code": "sca_database_stale",
                    "message": "grype vulnerability database is older than 72 hours",
                }
            )
        return result

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        if not isinstance(document, dict) or "matches" not in document:
            raise AdapterError("scanner_output_shape", "grype: missing 'matches'")
        envelopes: list[dict[str, Any]] = []
        for match in document["matches"]:
            vulnerability = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            locations = artifact.get("locations") or []
            path = str(locations[0].get("path") if locations else "unknown")
            fixed = (vulnerability.get("fix") or {}).get("versions") or []
            severity = str(vulnerability.get("severity") or "unknown").lower()
            envelopes.append(
                envelope(
                    run_id=run_id,
                    scanner="grype",
                    scanner_version="recorded",
                    rule_id="SR-0012",
                    native_id=str(vulnerability.get("id") or "unknown"),
                    category="MAP-017",
                    message=str(
                        f"{artifact.get('name', 'package')} {artifact.get('version', '')}"
                        f" is affected by {vulnerability.get('id', 'an advisory')}"
                    ).strip(),
                    file=path,
                    line_start=1,
                    line_end=1,
                    severity_raw=SEVERITY.get(severity, "unknown"),
                    cwe=["CWE-1395"],
                    owasp=["A06:2021"],
                    snippet=None,
                    package={
                        "purl": str(artifact.get("purl") or ""),
                        "installed_version": str(artifact.get("version") or ""),
                        "fixed_versions": [str(value) for value in fixed],
                        "advisory_ids": [str(vulnerability.get("id"))],
                        "epss": None,
                    },
                )
            )
        return envelopes


def _database_stale() -> bool:
    """Best-effort freshness check; an absent stamp is unknown, not stale.

    The database lives in Grype's own cache directory, never beside the temp
    report, so the check reads the ``metadata.json`` Grype writes there. A
    directory that cannot be located or parsed stays unknown rather than
    failing the scan.
    """
    for directory in _database_directories():
        metadata = directory / "metadata.json"
        if not metadata.is_file():
            continue
        try:
            document = json.loads(metadata.read_text(encoding="utf-8"))
            built = datetime.fromisoformat(
                str(document["built"]).replace("Z", "+00:00")
            )
            if built.tzinfo is None:
                built = built.replace(tzinfo=timezone.utc)
        except (OSError, ValueError, KeyError, TypeError):
            return False
        return datetime.now(timezone.utc) - built > timedelta(hours=72)
    return False


def _database_directories() -> list[Path]:
    candidates: list[Path] = []
    override = os.environ.get("GRYPE_DB_CACHE_DIR")
    if override:
        candidates.append(Path(override))
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        candidates.append(Path(xdg) / "grype" / "db")
    candidates.append(Path.home() / ".cache" / "grype" / "db")
    candidates.append(Path.home() / ".grype" / "db")
    return candidates
