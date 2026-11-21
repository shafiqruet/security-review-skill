"""Scanner adapters and the raw finding envelope (§5.4, §5.5).

Each adapter owns one scanner's invocation and one parser. Parsers are total:
an unexpected shape raises :class:`AdapterError` instead of yielding a smaller
finding set, because an incomplete scan must never look clean (§5.11).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import AdapterError
from ..redact import redact_text
from ..util import new_run_id


@dataclass
class AdapterResult:
    scanner: str
    scanner_version: str = "unknown"
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    skipped_reason: str | None = None
    errors: list[dict[str, str]] = field(default_factory=list)
    command: list[str] = field(default_factory=list)

    @property
    def ran(self) -> bool:
        return self.skipped_reason is None


def run_id_of(document: dict[str, Any]) -> str:
    value = str(document.get("run_id") or "")
    return value if len(value) == 16 else new_run_id()


def envelope(
    *,
    run_id: str,
    scanner: str,
    scanner_version: str,
    rule_id: str,
    native_id: str,
    category: str,
    message: str,
    file: str,
    line_start: int,
    line_end: int | None = None,
    severity_raw: str = "unknown",
    cwe: list[str] | None = None,
    owasp: list[str] | None = None,
    snippet: str | None = None,
    commit_sha: str | None = None,
    target_id: str | None = None,
    package: dict[str, Any] | None = None,
    secret: dict[str, Any] | None = None,
    dataflow: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a schema-valid envelope. Optional blocks are omitted, not nulled.

    Ingestion redaction happens here, once, for every adapter: a match window
    or an interpolated message can carry the secret it matched (§11.6), so no
    adapter can leak one by forgetting its own redaction.
    """
    owasp = [value for value in (owasp or []) if value.endswith(":2021")]
    message = redact_text(message)
    if snippet:
        snippet = redact_text(snippet)
    document: dict[str, Any] = {
        "envelope_version": "1",
        "run_id": run_id,
        "scanner": scanner,
        "scanner_version": scanner_version or "unknown",
        "rule_id": rule_id,
        "native_id": native_id or rule_id,
        "category": category,
        "target_id": target_id,
        "message": message,
        "location": {
            "file": file.replace("\\", "/"),
            "line_start": max(1, int(line_start)),
            "line_end": max(1, int(line_end or line_start)),
            "snippet": snippet,
            "commit_sha": commit_sha,
        },
        "severity_raw": severity_raw if severity_raw in _SEVERITIES else "unknown",
        "mapping": {
            "cwe": list(cwe or []),
            "owasp": owasp,
            "verified": "cwe,owasp" if cwe and owasp else "none",
        },
        "sarif_rule_ref": None,
    }
    if package:
        document["package"] = package
    if secret:
        document["secret"] = secret
    if dataflow:
        document["dataflow"] = dataflow
    return document


_SEVERITIES = {"critical", "high", "medium", "low", "info", "unknown"}


class Adapter:
    name = "adapter"
    binary = ""
    minimum_series = ""

    def available(self) -> bool:
        return bool(self.binary) and shutil.which(self.binary) is not None

    def version(self) -> str:
        if not self.available():
            return "unavailable"
        for flag in ("--version", "version"):
            try:
                completed = subprocess.run(
                    [self.binary, flag],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            text = (completed.stdout or completed.stderr or "").strip()
            if text:
                return text.splitlines()[0][:120]
        return "unknown"

    def run(self, repo: Path, config, output: Path) -> AdapterResult:
        raise NotImplementedError

    def missing(self) -> AdapterResult:
        return AdapterResult(
            scanner=self.name,
            skipped_reason=f"{self.binary or self.name} not installed",
        )

    def parse_file(self, path: Path, run_id: str) -> AdapterResult:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise AdapterError(
                "scanner_output_unreadable", f"{self.name}: {error}"
            ) from error
        envelopes = self.parse(document, run_id)
        return AdapterResult(
            scanner=self.name, scanner_version="recorded", envelopes=envelopes
        )

    def parse(self, document: Any, run_id: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    @staticmethod
    def _execute(command: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
        environment = dict(os.environ)
        environment.setdefault("NO_COLOR", "1")
        try:
            return subprocess.run(
                command,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=environment,
            )
        except subprocess.TimeoutExpired as error:
            raise AdapterError(
                "scanner_timeout", f"{command[0]} exceeded {timeout}s"
            ) from error
        except OSError as error:
            raise AdapterError("scanner_failed", f"{command[0]}: {error}") from error
