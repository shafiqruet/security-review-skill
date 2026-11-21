"""TruffleHog adapter (§5.4).

TruffleHog emits newline-delimited JSON. Live verification is not attempted in
the static-only path; when the config asks for it the pipeline refuses earlier
(§5.2 requires the sandbox mode), so this adapter always records
``verified_active: false``.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from ..redact import fingerprint, redact_text
from .base import Adapter, AdapterResult, envelope


class TruffleHogAdapter(Adapter):
    name = "trufflehog"
    binary = "trufflehog"
    minimum_series = "3.80"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        if not self.available():
            return self.missing()
        settings = config.get("scanners.trufflehog", {})
        if settings.get("enabled") is False:
            return AdapterResult(scanner=self.name, skipped_reason="disabled in config")
        command = [self.binary, "filesystem", str(repo), "--json", "--no-update"]
        if not settings.get("live_verification", False):
            command.append("--no-verification")
        completed = self._execute(command, repo, 300)
        envelopes = self.parse_lines(completed.stdout, "0000000000000000")
        result = AdapterResult(
            scanner=self.name,
            scanner_version=self.version(),
            envelopes=envelopes,
            command=command,
        )
        return result

    def parse_lines(self, text: str, run_id: str) -> list[dict[str, Any]]:
        envelopes: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                document = json.loads(line)
            except json.JSONDecodeError as error:
                raise AdapterError(
                    "scanner_output_shape", f"trufflehog: {error}"
                ) from error
            envelopes.extend(self.parse(document, run_id))
        return envelopes

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        if not isinstance(document, dict) or "DetectorName" not in document:
            raise AdapterError(
                "scanner_output_shape", "trufflehog: finding without DetectorName"
            )
        metadata = (
            (document.get("SourceMetadata") or {}).get("Data") or {}
        )
        filesystem = metadata.get("Filesystem") or {}
        path = filesystem.get("file") or metadata.get("File") or "unknown"
        raw = str(document.get("Raw") or "")
        redacted = fingerprint(raw) if raw else "[REDACTED]"
        return [
            envelope(
                run_id=run_id,
                scanner="trufflehog",
                scanner_version="recorded",
                rule_id="SR-0007",
                native_id=str(document["DetectorName"]),
                category="MAP-008",
                message=redact_text(
                    f"Committed credential detected by TruffleHog detector {document['DetectorName']}"
                ),
                file=str(path),
                line_start=int(filesystem.get("line") or 1),
                line_end=int(filesystem.get("line") or 1),
                severity_raw="high",
                cwe=["CWE-798"],
                owasp=["A07:2021"],
                commit_sha=(document.get("SourceMetadata") or {}).get("Commit") or None,
                snippet=redacted,
                secret={
                    "detector": str(document["DetectorName"]),
                    "entropy": None,
                    "redacted": redacted,
                    "verified_active": bool(document.get("Verified", False)),
                },
            )
        ]
