"""Deterministic coverage ledger (§2.2, §5.11).

The report summarises coverage. This artifact records it per file, so a reader
can answer "was this file reviewed?" without trusting a count. Every exclusion
carries its reason, and every analyzer that did not run is recorded as skipped
rather than omitted.
"""

from __future__ import annotations

from typing import Any, Iterable

from .recon import ReconResult

SCHEMA_VERSION = "1"


def build_ledger(
    recon: ReconResult,
    *,
    applied: Iterable[str],
    skipped: Iterable[dict],
    rules: Iterable[str],
    mode: int,
) -> dict[str, Any]:
    files = [
        {
            "path": entry.path,
            "language": entry.language,
            "tier": recon.languages.get(entry.language, {}).get("tier", "C"),
            "loc": entry.loc,
            "entrypoint": entry.entrypoint,
            "status": "analyzed",
        }
        for entry in recon.entries
    ]
    skipped_rows = [
        {"analyzer": str(row.get("analyzer", "")), "reason": str(row.get("reason", ""))}
        for row in skipped
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "summary": {
            "files_total": recon.files_total,
            "files_analyzed": len(files),
            "files_excluded": len(recon.excluded),
            "loc_analyzed": recon.loc_analyzed,
            "entrypoints": len(recon.entrypoints),
        },
        "files": files,
        "excluded": [dict(row) for row in recon.excluded],
        "languages": dict(sorted(recon.languages.items())),
        "rules": sorted(str(rule) for rule in rules),
        "analyzers": {
            "applied": sorted(str(name) for name in applied),
            "skipped": skipped_rows,
        },
    }
