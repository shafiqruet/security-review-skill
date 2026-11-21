"""Gitleaks adapter (§5.4, §5.5).

Two invariants are enforced here, at ingestion: the raw secret never enters the
envelope, and the ``Match`` field is redacted before anything is written. The
adapter maps a provider detector onto the shipped hardcoded-credential rule so a
secret finding joins the same scoring and deduplication path as code findings.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from ..redact import fingerprint, redact_text
from .base import Adapter, AdapterResult, envelope


class GitleaksAdapter(Adapter):
    name = "gitleaks"
    binary = "gitleaks"
    minimum_series = "8.24"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        if not self.available():
            return self.missing()
        settings = config.get("scanners.gitleaks", {})
        if settings.get("enabled") is False:
            return AdapterResult(scanner=self.name, skipped_reason="disabled in config")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            report = Path(handle.name)
        command = [
            self.binary,
            "detect",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--no-banner",
        ]
        if not settings.get("history", True):
            command.append("--no-git")
        config_path = settings.get("config")
        if config_path and Path(config_path).is_file():
            command.extend(["--config", str(config_path)])
        completed = self._execute(command, repo, 120)
        if not report.is_file():
            raise AdapterError(
                "scanner_output_missing",
                f"gitleaks produced no report (exit {completed.returncode})",
            )
        result = self.parse_file(report, "0000000000000000")
        result.scanner_version = self.version()
        result.command = command
        report.unlink(missing_ok=True)
        return result

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        if not isinstance(document, list):
            raise AdapterError(
                "scanner_output_shape", "gitleaks: expected a JSON array of findings"
            )
        envelopes: list[dict[str, Any]] = []
        for item in document:
            if not isinstance(item, dict) or "RuleID" not in item:
                raise AdapterError(
                    "scanner_output_shape", "gitleaks: finding without RuleID"
                )
            raw_secret = str(item.get("Secret") or item.get("Match") or "")
            redacted = fingerprint(raw_secret) if raw_secret else "[REDACTED]"
            message = redact_text(
                f"Committed credential detected by Gitleaks rule {item['RuleID']}"
            )
            envelopes.append(
                envelope(
                    run_id=run_id,
                    scanner="gitleaks",
                    scanner_version="recorded",
                    rule_id="SR-0007",
                    native_id=str(item["RuleID"]),
                    category="MAP-008",
                    message=message,
                    file=str(item.get("File") or "unknown"),
                    line_start=int(item.get("StartLine") or 1),
                    line_end=int(item.get("EndLine") or item.get("StartLine") or 1),
                    severity_raw="high",
                    cwe=["CWE-798"],
                    owasp=["A07:2021"],
                    snippet=redacted,
                    commit_sha=item.get("Commit") or None,
                    secret={
                        "detector": str(item["RuleID"]),
                        "entropy": float(item["Entropy"]) if item.get("Entropy") is not None else None,
                        "redacted": redacted,
                        "verified_active": False,
                    },
                )
            )
        return envelopes
