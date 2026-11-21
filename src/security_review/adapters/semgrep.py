"""Semgrep adapter (§5.4).

Semgrep is the primary code detector: the authored pack uses taint mode, so the
parser keeps the data-flow steps when Semgrep reports them. Registry rules are
not bundled (they carry their own licence), so this adapter only ever runs the
pack the config names.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from ..paths import skill_dir
from ..redact import redact_text
from .base import Adapter, AdapterResult, envelope

SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}


class SemgrepAdapter(Adapter):
    name = "semgrep"
    binary = "semgrep"
    minimum_series = "1.90"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        if not self.available():
            return self.missing()
        settings = config.get("scanners.semgrep", {})
        if settings.get("enabled") is False:
            return AdapterResult(scanner=self.name, skipped_reason="disabled in config")
        # The rule pack lives in the skill bundle, not in the reviewed
        # repository: a relative pack path is resolved against the skill
        # directory, never against the scan cwd, or Semgrep would read a pack
        # the reviewed repository planted (trust boundary, §11.2).
        configured = settings.get("rule_packs") or config.get("rules.packs") or [
            "rules/semgrep/"
        ]
        packs = [self._resolve_pack(pack) for pack in configured]
        targets = [str(t.get("path", ".")) for t in config.get("targets", [])]
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            report = Path(handle.name)
        command = [
            self.binary,
            "--json",
            "--quiet",
            "--output",
            str(report),
            "--timeout",
            str(int(settings.get("timeout_seconds", 30))),
            "--max-memory",
            str(int(settings.get("max_memory_mb", 4000))),
        ]
        for pack in packs:
            command.extend(["--config", str(pack)])
        command.extend(targets)
        completed = self._execute(
            command, repo, int(settings.get("timeout_seconds", 30)) + 30
        )
        # Semgrep exits 1 when it finds something, 0 when it does not; both are
        # successful runs. A missing report file is a real failure.
        if not report.is_file():
            raise AdapterError(
                "scanner_output_missing",
                f"semgrep produced no report (exit {completed.returncode})",
            )
        result = self.parse_file(report, "0000000000000000")
        result.scanner_version = self.version()
        result.command = command
        report.unlink(missing_ok=True)
        return result

    @staticmethod
    def _resolve_pack(pack: str) -> str:
        """Resolve a pack path: absolute stays, relative anchors at the skill."""
        candidate = Path(pack)
        if candidate.is_absolute():
            return str(candidate)
        resolved = (skill_dir() / pack).resolve()
        if not resolved.exists():
            raise AdapterError(
                "rule_pack_missing",
                f"semgrep rule pack {pack!r} not found at {resolved}",
            )
        return str(resolved)

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        if not isinstance(document, dict) or "results" not in document:
            raise AdapterError(
                "scanner_output_shape", "semgrep: missing 'results' array"
            )
        envelopes: list[dict[str, Any]] = []
        for result in document["results"]:
            if "check_id" not in result or "path" not in result:
                raise AdapterError(
                    "scanner_output_shape", "semgrep: result without check_id/path"
                )
            metadata = (result.get("extra") or {}).get("metadata") or {}
            rule_id = str(metadata.get("id") or result["check_id"])
            start = result.get("start") or {}
            end = result.get("end") or {}
            severity = str(
                (result.get("extra") or {}).get("severity")
                or metadata.get("severity")
                or "unknown"
            ).upper()
            owasp = [
                str(value).upper()
                for value in metadata.get("owasp", [])
                if str(value).upper().endswith(":2021")
            ]
            dataflow = []
            for step in (result.get("extra") or {}).get("dataflow_trace", []) or []:
                location = step.get("location") or step.get("sink") or {}
                if isinstance(location, dict) and location.get("path"):
                    dataflow.append(
                        {
                            "file": str(location["path"]),
                            "line": int(location.get("start", {}).get("line", 1)),
                            "label": "sink",
                        }
                    )
            envelopes.append(
                envelope(
                    run_id=run_id,
                    scanner="semgrep",
                    scanner_version="recorded",
                    rule_id=rule_id,
                    native_id=str(result["check_id"]),
                    category=str(metadata.get("category") or "MAP-000"),
                    message=str((result.get("extra") or {}).get("message") or result.get("message") or "Semgrep finding"),
                    file=str(result["path"]),
                    line_start=int(start.get("line", 1)),
                    line_end=int(end.get("line", start.get("line", 1))),
                    severity_raw=SEVERITY.get(severity, "unknown"),
                    cwe=[str(value) for value in metadata.get("cwe", [])],
                    owasp=owasp,
                    # Ingestion redaction (§11.6): a match window can contain
                    # a secret; the raw value never reaches an artefact.
                    snippet=redact_text(str((result.get("extra") or {}).get("lines") or ""))[:400] or None,
                    dataflow=dataflow or None,
                )
            )
        return envelopes
