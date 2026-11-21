#!/usr/bin/env python3
"""Regenerate the shipped JSON Schemas from SECURITY_REVIEW_SKILL_PLAN.md.

The plan is the audit trail for every decision the code makes (§14.2). The
contracts in §5.2, §5.5, §5.11, §9.1, §9.2, §3.1 and §5.4 are written as YAML
so a reader can review them; the shipped artefacts are JSON Schema. This script
is the single conversion path, so a plan edit can never drift from a schema
silently.

Usage:
    python3 tools/extract_plan_contracts.py [--check]

``--check`` exits 1 when a shipped schema differs from the plan.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "SECURITY_REVIEW_SKILL_PLAN.md"
SCHEMA_DIR = ROOT / "plugins/security-review/skills/security-review/schemas"

# Section anchor -> shipped file name. The anchor is the line that opens the
# fenced YAML block; the anchor text is stable across revisions of the plan.
CONTRACTS = {
    "StandardsMappingRow": "mapping.schema.json",
    "SecurityReviewConfig": "config.schema.json",
    "ScannerVersionLock": "versions-lock.schema.json",
    "RawFindingEnvelope": "envelope.schema.json",
    "RunManifest": "manifest.schema.json",
    "SecurityReviewFinding": "finding.schema.json",
    "SecurityReviewReport": "report.schema.json",
}


def _fenced_blocks(lines: list[str]) -> dict[str, str]:
    """Map the first ``title:``/``$id:`` inside each ```yaml fence to its body."""
    blocks: dict[str, str] = {}
    index = 0
    while index < len(lines):
        if lines[index].startswith("```yaml"):
            end = index + 1
            while end < len(lines) and not lines[end].startswith("```"):
                end += 1
            body = "\n".join(lines[index + 1 : end])
            index = end + 1
            try:
                parsed = yaml.safe_load(body)
            except yaml.YAMLError:
                continue
            if isinstance(parsed, dict):
                key = parsed.get("title") or parsed.get("$id")
                if isinstance(key, str):
                    blocks.setdefault(key.rsplit("/", 1)[-1].split(".")[0], body)
                    blocks.setdefault(key, body)
                    if isinstance(parsed.get("title"), str):
                        blocks.setdefault(parsed["title"], body)
            continue
        index += 1
    return blocks


def build() -> dict[str, dict]:
    lines = PLAN.read_text(encoding="utf-8").splitlines()
    blocks = _fenced_blocks(lines)
    result: dict[str, dict] = {}
    for anchor, filename in CONTRACTS.items():
        body = blocks.get(anchor)
        if body is None:
            raise SystemExit(f"plan block not found for {anchor}")
        result[filename] = yaml.safe_load(body)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the shipped schemas match the plan instead of writing",
    )
    args = parser.parse_args(argv)
    schemas = build()
    status = 0
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    for filename, schema in schemas.items():
        rendered = json.dumps(schema, indent=2, sort_keys=False) + "\n"
        target = SCHEMA_DIR / filename
        if args.check:
            if not target.exists() or target.read_text(encoding="utf-8") != rendered:
                print(f"stale: {target.relative_to(ROOT)}", file=sys.stderr)
                status = 1
            continue
        target.write_text(rendered, encoding="utf-8")
        print(f"wrote {target.relative_to(ROOT)}")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
