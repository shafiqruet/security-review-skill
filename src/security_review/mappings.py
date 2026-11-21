"""Standards mapping resolution and verification (§3, §3.4).

``mappings.verified.yaml`` is the only mapping file a report reads. The verifier
resolves every identifier against a pinned catalogue and recomputes the
``verified`` value; a catalogue that is not complete in v0.1 leaves its axis
unverified rather than guessed, which is why every row ships as
``verified: cwe,owasp`` until the pinning procedure of §3.4 passes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .errors import MappingError
from .paths import references_dir

AXES = ("cwe", "owasp", "asvs", "pci", "soc2", "iso27001")

CATALOGUE_FILES = {
    "cwe": "cwe-list.json",
    "owasp": "owasp-top10-2021.yaml",
    "asvs": "asvs-5.0.json",
    "pci": "pci-dss-4.0-requirements.yaml",
    "soc2": "soc2-tsc.yaml",
    "iso27001": "iso27001-2022-annex-a.yaml",
}


@dataclass(frozen=True)
class MappingRow:
    map_id: str
    check: str
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    cvss_vector: str
    asvs: tuple[str, ...]
    pci: tuple[str, ...]
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    verified: str
    verified_detail: dict[str, bool]

    def ids(self, axis: str) -> tuple[str, ...]:
        return tuple(getattr(self, axis))

    def verification_axis(self, axis: str) -> bool:
        """Whether this row's ``axis`` identifiers were verified by catalogue."""
        return bool(self.verified_detail.get(axis, False))

    def serialize(self) -> dict[str, Any]:
        return {
            "map_id": self.map_id,
            "check": self.check,
            "cwe": list(self.cwe),
            "owasp": list(self.owasp),
            "cvss_vector": self.cvss_vector,
            "asvs": list(self.asvs),
            "pci": list(self.pci),
            "soc2": list(self.soc2),
            "iso27001": list(self.iso27001),
            "verified": self.verified,
            "verified_detail": dict(self.verified_detail),
        }


def _standards_dir(directory: Path | None = None) -> Path:
    return directory or references_dir() / "standards"


def _load_catalogue(directory: Path, name: str) -> dict[str, Any]:
    path = directory / name
    if not path.is_file():
        return {"entries": [], "complete": False, "source": "missing"}
    if name.endswith(".json"):
        return json.loads(path.read_text(encoding="utf-8"))
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_rows(directory: Path | None = None, verified: bool = True) -> dict[str, MappingRow]:
    """Load the mapping rows; prefer the verified file when it exists."""
    directory = _standards_dir(directory)
    filename = "mappings.verified.yaml" if verified else "mappings.yaml"
    path = directory / filename
    if verified and not path.is_file():
        path = directory / "mappings.yaml"
    if not path.is_file():
        raise MappingError("mappings_missing", f"no mapping file under {directory}")
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rows: dict[str, MappingRow] = {}
    for entry in document.get("rows", []):
        row = MappingRow(
            map_id=entry["map_id"],
            check=entry["check"],
            cwe=tuple(entry.get("cwe", [])),
            owasp=tuple(entry.get("owasp", [])),
            cvss_vector=entry["cvss_vector"],
            asvs=tuple(entry.get("asvs", [])),
            pci=tuple(entry.get("pci", [])),
            soc2=tuple(entry.get("soc2", [])),
            iso27001=tuple(entry.get("iso27001", [])),
            verified=entry.get("verified", "none"),
            verified_detail=dict(entry.get("verified_detail", {})),
        )
        rows[row.map_id] = row
    return rows


def verify(directory: Path | None = None, strict: bool = False) -> list[MappingRow]:
    """Resolve every row against the pinned catalogues and recompute `verified`."""
    directory = _standards_dir(directory)
    path = directory / "mappings.yaml"
    if not path.is_file():
        raise MappingError("mappings_missing", f"no mappings.yaml under {directory}")
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    catalogues = {
        axis: _load_catalogue(directory, filename)
        for axis, filename in CATALOGUE_FILES.items()
    }
    seen: set[str] = set()
    verified_rows: list[MappingRow] = []
    for entry in document.get("rows", []):
        map_id = entry["map_id"]
        if map_id in seen:
            raise MappingError("duplicate_map_id", f"duplicate {map_id}")
        seen.add(map_id)
        detail: dict[str, bool] = {}
        for axis in AXES:
            catalogue = catalogues[axis]
            entries = {str(value) for value in catalogue.get("entries", [])}
            values = entry.get(axis) or []
            complete = bool(catalogue.get("complete", False))
            known = all(str(value) in entries for value in values) if values else False
            if complete and values and not known:
                raise MappingError(
                    "unknown_mapping_id",
                    f"{map_id}: unknown {axis} identifier(s): "
                    + ", ".join(v for v in values if str(v) not in entries),
                )
            detail[axis] = bool(known and complete)
        if detail["cwe"] and detail["owasp"]:
            verified = "all" if all(detail.values()) else "cwe,owasp"
        else:
            verified = "none"
        claimed = entry.get("verified", "none")
        if strict and claimed not in ("none", verified):
            raise MappingError(
                "verified_contradiction",
                f"{map_id}: claims verified={claimed} but detail resolves to {verified}",
            )
        verified_rows.append(
            MappingRow(
                map_id=map_id,
                check=entry["check"],
                cwe=tuple(entry.get("cwe", [])),
                owasp=tuple(entry.get("owasp", [])),
                cvss_vector=entry["cvss_vector"],
                asvs=tuple(entry.get("asvs", [])),
                pci=tuple(entry.get("pci", [])),
                soc2=tuple(entry.get("soc2", [])),
                iso27001=tuple(entry.get("iso27001", [])),
                verified=verified,
                verified_detail=detail,
            )
        )
    return verified_rows


def write_verified(rows: list[MappingRow], directory: Path | None = None) -> Path:
    directory = _standards_dir(directory)
    target = directory / "mappings.verified.yaml"
    header = (
        "# Generated by scripts/verify_mappings.py. Do not edit.\n"
        "# Only this file is read by a report.\n"
    )
    body = yaml.safe_dump(
        {"version": "1", "owasp_edition": "2025", "rows": [row.serialize() for row in rows]},
        sort_keys=False,
    )
    target.write_text(header + body, encoding="utf-8")
    return target
