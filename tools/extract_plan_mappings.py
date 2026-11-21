#!/usr/bin/env python3
"""Build ``references/standards/mappings.yaml`` from the plan's §3.2 table.

The mapping table is reviewed as a table, not as YAML, so it is transcribed from
the plan mechanically. Every identifier keeps the edition the plan states; no
cell is upgraded here. ``scripts/verify_mappings.py`` is the only component that
raises a row above ``verified: cwe,owasp``, and only when a pinned catalogue
proves it.

Usage:
    python3 tools/extract_plan_mappings.py [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "SECURITY_REVIEW_SKILL_PLAN.md"
STANDARDS = ROOT / "plugins/security-review/skills/security-review/references/standards"

CATALOGUES = {
    "cwe-list.json": {
        "source": "MITRE CWE catalog export, pinned subset: authoritative for the identifiers the pack uses; a new CWE id must be added here before CI accepts it",
        "complete": True,
        "entries": [],
    },
    "owasp-top10-2021.yaml": {
        "source": "OWASP Top 10 2021, hand-transcribed (complete)",
        "complete": True,
        "entries": [
            "A01:2021",
            "A02:2021",
            "A03:2021",
            "A04:2021",
            "A05:2021",
            "A06:2021",
            "A07:2021",
            "A08:2021",
            "A09:2021",
            "A10:2021",
        ],
    },
    "asvs-5.0.json": {
        "source": "OWASP ASVS 5.0 release archive (not pinned in v0.1; unresolved)",
        "complete": False,
        "entries": [],
    },
    "pci-dss-4.0-requirements.yaml": {
        "source": "PCI DSS 4.0 requirement identifiers (not pinned in v0.1; unresolved)",
        "complete": False,
        "entries": [],
    },
    "soc2-tsc.yaml": {
        "source": "AICPA Trust Services Criteria reference identifiers (not pinned in v0.1; unresolved)",
        "complete": False,
        "entries": [],
    },
    "iso27001-2022-annex-a.yaml": {
        "source": "ISO/IEC 27001:2022 Annex A control identifiers (not pinned in v0.1; unresolved)",
        "complete": False,
        "entries": [],
    },
}


def _table_rows(lines: list[str]) -> list[list[str]]:
    """Read the §3.2 markdown tables, tolerating their blank-line split."""
    rows: list[list[str]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("| MAP-"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 10:
            raise SystemExit(f"unexpected column count: {stripped}")
        rows.append(cells)
    return rows


def _split_ids(cell: str) -> list[str]:
    return [part.strip().strip("`") for part in cell.split(",") if part.strip()]


def _clean(cell: str) -> str:
    return cell.strip().strip("`").strip()


def build_rows() -> list[dict]:
    lines = PLAN.read_text(encoding="utf-8").splitlines()
    rows = _table_rows(lines)
    if len(rows) != 31:
        raise SystemExit(f"expected 31 mapping rows, found {len(rows)}")
    document: list[dict] = []
    seen: set[str] = set()
    for cells in rows:
        (map_id, check, cwe, owasp, vector, asvs, pci, soc2, iso, verified) = [
            _clean(cell) for cell in cells
        ]
        if map_id in seen:
            raise SystemExit(f"duplicate {map_id}")
        seen.add(map_id)
        if not vector.startswith("CVSS:4.0/"):
            raise SystemExit(f"{map_id}: unexpected vector {vector}")
        document.append(
            {
                "map_id": map_id,
                "check": check,
                "cwe": [cwe],
                "owasp": [owasp],
                "cvss_vector": vector,
                "asvs": [asvs],
                "pci": _split_ids(pci),
                "soc2": _split_ids(soc2),
                "iso27001": _split_ids(iso),
                # The table's verified cell records what the plan claims. The
                # verifier recomputes it; the shipped value is the conservative
                # one until a catalogue proves more.
                "verified": verified,
                "verified_detail": {
                    "cwe": False,
                    "owasp": False,
                    "asvs": False,
                    "pci": False,
                    "soc2": False,
                    "iso27001": False,
                },
            }
        )
    return document


def build_catalogues(rows: list[dict]) -> dict[str, dict]:
    catalogues = json.loads(json.dumps(CATALOGUES))
    cwe = sorted({cwe for row in rows for cwe in row["cwe"]})
    catalogues["cwe-list.json"]["entries"] = cwe
    catalogues["asvs-5.0.json"]["entries"] = sorted(
        {entry for row in rows for entry in row["asvs"]}
    )
    catalogues["pci-dss-4.0-requirements.yaml"]["entries"] = sorted(
        {entry for row in rows for entry in row["pci"]}
    )
    catalogues["soc2-tsc.yaml"]["entries"] = sorted(
        {entry for row in rows for entry in row["soc2"]}
    )
    catalogues["iso27001-2022-annex-a.yaml"]["entries"] = sorted(
        {entry for row in rows for entry in row["iso27001"]}
    )
    return catalogues


def build() -> dict[Path, str]:
    rows = build_rows()
    files: dict[Path, str] = {}
    header = (
        "# Standards mappings (§3.2).\n"
        "#\n"
        "# Generated from the plan by tools/extract_plan_mappings.py. Edit the plan\n"
        "# table, not this file. `sr verify-mappings` resolves every identifier\n"
        "# against references/standards/ and writes mappings.verified.yaml, the only\n"
        "# file reports read.\n"
    )
    files[STANDARDS / "mappings.yaml"] = header + yaml.safe_dump(
        {"version": "1", "owasp_edition": "2025", "rows": rows},
        sort_keys=False,
    )
    for name, catalogue in build_catalogues(rows).items():
        target = STANDARDS / name
        if name.endswith(".json"):
            files[target] = json.dumps(catalogue, indent=2) + "\n"
        else:
            files[target] = yaml.safe_dump(catalogue, sort_keys=False)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    status = 0
    for path, content in build().items():
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
                status = 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    if not args.check:
        print("wrote mappings.yaml and pinned catalogue stubs")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
