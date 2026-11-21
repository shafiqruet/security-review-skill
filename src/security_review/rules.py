"""Rule pack loading and metadata access (§6).

Rules are data. The loader reads the pack, checks the metadata contract, and
computes the pack digest that travels in the run manifest. A rule that is
missing a mandatory statement of what it does not detect is not shippable, so
the loader refuses it rather than running a rule whose blind spots are unknown.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .errors import ContractError
from .paths import rules_dir


@dataclass(frozen=True)
class Rule:
    id: str
    version: str
    name: str
    severity: str
    coverage_state: str
    category: str
    also_categories: tuple[str, ...]
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    owasp_edition: str
    asvs_objective: str
    cvss_vector: str
    languages: tuple[str, ...]
    dialects: tuple[str, ...]
    description: str
    remediation: str
    references: tuple[str, ...]
    not_detected: tuple[str, ...]
    llm_only: bool
    dialect: str
    file: str
    data_flow: dict[str, list[str]] = field(default_factory=dict)

    @property
    def categories(self) -> tuple[str, ...]:
        return (self.category,) + self.also_categories


def _index(root: Path) -> dict:
    path = root / "index.yaml"
    if not path.is_file():
        return {}
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("rules", {})


def load_rules(root: Path | None = None) -> dict[str, Rule]:
    root = root or rules_dir()
    index = _index(root)
    rules: dict[str, Rule] = {}
    for path in sorted(root.rglob("*.yaml")):
        if path.name == "index.yaml" or "external" in path.parts:
            continue
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            continue
        if "rules" in document:
            for entry in document["rules"]:
                metadata = entry.get("metadata", {})
                if "id" not in metadata:
                    continue
                rule = _build(metadata, entry, path.relative_to(root).as_posix(), index)
                rules[rule.id] = rule
        elif "id" in document and str(document["id"]).startswith("SR-"):
            rule = _build(document, document, path.relative_to(root).as_posix(), index)
            rules[rule.id] = rule
    if not rules:
        raise ContractError("rule_pack_empty", f"no rules found under {root}")
    return dict(sorted(rules.items()))


def _build(metadata: dict, body: dict, relative: str, index: dict) -> Rule:
    rule_id = str(metadata["id"])
    for required in (
        "version",
        "name",
        "severity",
        "coverage_state",
        "cwe",
        "owasp",
        "cvss_vector",
        "not_detected",
    ):
        if required not in metadata:
            raise ContractError(
                "rule_metadata_incomplete", f"{rule_id}: missing {required}"
            )
    if not metadata["not_detected"]:
        raise ContractError(
            "rule_blind_spots_missing",
            f"{rule_id}: a rule must state what it does not detect (§6.4)",
        )
    entry = index.get(rule_id, {})
    dialects = metadata.get("dialects") or entry.get("dialect") or body.get("dialects")
    if isinstance(dialects, str):
        dialects = [dialects]
    data_flow = metadata.get("data_flow") or {}
    return Rule(
        id=rule_id,
        version=str(metadata["version"]),
        name=str(metadata["name"]),
        severity=str(metadata["severity"]).lower(),
        coverage_state=str(metadata["coverage_state"]),
        category=str(entry.get("category", "MAP-000")),
        also_categories=tuple(entry.get("also_categories", [])),
        cwe=tuple(metadata["cwe"]),
        owasp=tuple(metadata["owasp"]),
        owasp_edition=str(metadata.get("owasp_edition", "2025")),
        asvs_objective=str(metadata.get("asvs_objective", "")),
        cvss_vector=str(metadata["cvss_vector"]),
        languages=tuple(metadata.get("languages", [])),
        dialects=tuple(dialects or []),
        description=str(metadata.get("description", "")).strip(),
        remediation=str(metadata.get("remediation", "")).strip(),
        references=tuple(metadata.get("references", [])),
        not_detected=tuple(metadata["not_detected"]),
        llm_only=bool(entry.get("llm_only", False)),
        dialect=str(entry.get("dialect", (dialects or [""])[0])),
        file=relative,
        data_flow={
            "sources": list(data_flow.get("sources", [])),
            "sinks": list(data_flow.get("sinks", [])),
            "sanitizers": list(data_flow.get("sanitizers", [])),
        },
    )


def rule_pack_digest(root: Path | None = None) -> str:
    """SHA-256 over every pack file, sorted by relative path (§5.11)."""
    root = root or rules_dir()
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()
