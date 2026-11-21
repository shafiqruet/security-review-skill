"""Re-prove that every reported finding still exists at its cited line.

The CLI never edits the repository. This module is the read-only counterpart of
that rule: it re-opens each cited file, reads the cited lines, and compares the
redacted source with the quote recorded in the finding. A stale or invented
citation is reported as ``mismatch`` or ``missing`` rather than being trusted.

Exit code 6 (``UNVERIFIED_MAPPING``, the verification-failure code) is used for
a mismatch, so a caller can gate on it exactly as it gates on a digest failure.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .errors import ConfigError
from .redact import redact_text

MAX_QUOTE = 400


def _load(run_dir: Path) -> tuple[dict, dict]:
    report_path = run_dir / "report.json"
    manifest_path = run_dir / "manifest.json"
    if not report_path.is_file() or not manifest_path.is_file():
        raise ConfigError(
            "report_missing",
            f"{run_dir} has no report.json and manifest.json; run `sr scan` first",
        )
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ConfigError("report_unparsable", f"{run_dir}: {error}") from error
    return report, manifest


def _normalised(line: str) -> str:
    return " ".join(line.split())


def _quote_matches(expected: str, actual: str) -> bool:
    """Compare a recorded quote with the current redacted source.

    Whitespace is normalised because a formatter may re-indent a file without
    changing the code. Every non-empty line of the quote must still appear in
    the source window; a redacted credential is compared by its redaction
    marker, never by the secret itself.
    """
    expected_lines = [_normalised(line) for line in expected.splitlines() if line.strip()]
    if not expected_lines:
        return False
    actual_text = _normalised(actual)
    return all(line in actual_text for line in expected_lines)


def _citation(finding: dict) -> tuple[str, int, str]:
    citations = finding.get("evidence", {}).get("citations") or []
    for citation in citations:
        return (
            str(citation.get("file") or finding["location"]["file"]),
            int(citation.get("line") or finding["location"]["line_start"]),
            str(citation.get("quote") or ""),
        )
    return (
        str(finding["location"]["file"]),
        int(finding["location"]["line_start"]),
        str(finding["location"].get("snippet") or ""),
    )


def verify_run(run_dir: Path, *, repo: Path | None = None) -> dict[str, Any]:
    """Check every finding citation against the reviewed repository."""
    report, manifest = _load(Path(run_dir))
    recorded_root = (manifest.get("repo") or {}).get("root")
    if repo is None and not recorded_root:
        raise ConfigError(
            "report_incomplete",
            f"{run_dir}/manifest.json does not name the reviewed repository; pass --repo",
        )
    root = Path(repo) if repo is not None else Path(recorded_root)
    if not root.is_dir():
        raise ConfigError(
            "repo_missing",
            f"reviewed repository {root} is not available; pass --repo to check a copy",
        )
    results: list[dict[str, Any]] = []
    for finding in report.get("findings", []):
        path, line, quote = _citation(finding)
        entry: dict[str, Any] = {
            "finding_id": finding.get("finding_id"),
            "rule_id": finding.get("rule_id"),
            "file": path,
            "line": line,
            "status": "exact",
        }
        # A report is untrusted input: a citation that escapes the reviewed
        # repository (absolute path, ``..``, or an in-repo symlink pointing
        # outwards) is recorded as missing, never read.
        root_resolved = root.resolve()
        absolute = (root / path).resolve()
        if absolute != root_resolved and root_resolved not in absolute.parents:
            entry.update(
                status="missing",
                detail="citation path escapes the reviewed repository; not read",
            )
            results.append(entry)
            continue
        if not absolute.is_file():
            entry.update(status="missing", detail="cited file does not exist")
            results.append(entry)
            continue
        try:
            lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            entry.update(status="missing", detail=f"cited file cannot be read: {error}")
            results.append(entry)
            continue
        if line < 1 or line > len(lines):
            entry.update(
                status="missing",
                detail=f"cited line {line} is outside the file ({len(lines)} lines)",
            )
            results.append(entry)
            continue
        # A finding may cite a multi-line sink. Read the range the report
        # recorded, and never fewer lines than the quote itself claims.
        end = max(
            int(finding["location"].get("line_end") or line),
            line + max(len(quote.splitlines()) - 1, 0),
        )
        if end > len(lines):
            entry.update(
                status="missing",
                detail=f"cited range {line}-{end} is outside the file ({len(lines)} lines)",
            )
            results.append(entry)
            continue
        actual = redact_text("\n".join(lines[line - 1 : end]))[:MAX_QUOTE]
        entry["quote"] = quote[:MAX_QUOTE]
        entry["source"] = actual
        if not _quote_matches(quote, actual):
            entry.update(
                status="mismatch",
                detail="the cited line no longer contains the recorded quote",
            )
        results.append(entry)
    exact = sum(1 for entry in results if entry["status"] == "exact")
    return {
        "status": "exact" if exact == len(results) else "mismatch",
        "run": str(Path(run_dir)),
        "repo": str(root),
        "findings": len(results),
        "exact": exact,
        "mismatched": len(results) - exact,
        "results": results,
    }
