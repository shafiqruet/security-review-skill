"""OSV-Scanner adapter: vulnerable dependencies (§5.4, §7.5).

OSV carries the fixed version inside the affected ranges, which is the field a
fix recommendation needs. The adapter keeps every fixed version it finds rather
than the first, because the smallest safe upgrade is a decision a human makes.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from .base import Adapter, AdapterResult, envelope

SEVERITY = {
    "critical": "critical",
    "high": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
}


class OsvScannerAdapter(Adapter):
    name = "osv-scanner"
    binary = "osv-scanner"
    minimum_series = "2.0"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        if not self.available():
            return self.missing()
        settings = config.get("scanners.sca", {})
        if settings.get("enabled") is False:
            return AdapterResult(scanner=self.name, skipped_reason="disabled in config")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
            report = Path(handle.name)
        command = [
            self.binary,
            "--format",
            "json",
            "--output",
            str(report),
            "--recursive",
            str(repo),
        ]
        completed = self._execute(command, repo, 300)
        if not report.is_file():
            raise AdapterError(
                "scanner_output_missing",
                f"osv-scanner produced no report (exit {completed.returncode})",
            )
        result = self.parse_file(report, "0000000000000000")
        result.scanner_version = self.version()
        result.command = command
        report.unlink(missing_ok=True)
        return result

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        if not isinstance(document, dict) or "results" not in document:
            raise AdapterError("scanner_output_shape", "osv-scanner: missing 'results'")
        envelopes: list[dict[str, Any]] = []
        for result in document["results"]:
            source = result.get("source") or {}
            path = str(source.get("path") or "unknown")
            for package_entry in result.get("packages") or []:
                package = package_entry.get("package") or {}
                for vulnerability in package_entry.get("vulnerabilities") or []:
                    fixed: list[str] = []
                    for affected in vulnerability.get("affected") or []:
                        for range_entry in affected.get("ranges") or []:
                            for event in range_entry.get("events") or []:
                                if isinstance(event, dict) and event.get("fixed"):
                                    fixed.append(str(event["fixed"]))
                    severity = str(
                        (vulnerability.get("database_specific") or {}).get("severity")
                        or (vulnerability.get("severity") or [{}])[0].get("type")
                        or "unknown"
                    ).lower()
                    purl = _purl(package)
                    envelopes.append(
                        envelope(
                            run_id=run_id,
                            scanner="osv-scanner",
                            scanner_version="recorded",
                            rule_id="SR-0012",
                            native_id=str(vulnerability.get("id") or "unknown"),
                            category="MAP-017",
                            message=str(
                                f"{package.get('name', 'package')} {package.get('version', '')}"
                                f" is affected by {vulnerability.get('id', 'an advisory')}"
                            ).strip(),
                            file=path,
                            line_start=1,
                            line_end=1,
                            severity_raw=SEVERITY.get(severity, "unknown"),
                            cwe=["CWE-1395"],
                            owasp=["A06:2021"],
                            package={
                                "purl": purl,
                                "installed_version": str(package.get("version") or ""),
                                "fixed_versions": sorted(set(fixed)),
                                "advisory_ids": [str(vulnerability.get("id"))],
                                "epss": None,
                            },
                        )
                    )
        return envelopes


def _purl(package: dict[str, Any]) -> str:
    name = str(package.get("name") or "")
    version = str(package.get("version") or "")
    ecosystem = str(package.get("ecosystem") or "").lower()
    if not name:
        return ""
    if ecosystem:
        return f"pkg:{ecosystem}/{name}" + (f"@{version}" if version else "")
    return f"pkg:generic/{name}" + (f"@{version}" if version else "")
