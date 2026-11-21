"""Phase 4 and 5: normalize, refute, deduplicate, and score findings (§4.6, §8).

The order matters. Refutation runs before severity is finalized, so a finding
that a sanitizer already neutralises never ships with a High label. Dedup runs
before identifiers are assigned, so identifiers depend on the finding set rather
than on scanner order.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from ..languages import LanguageRegistry, detect_language
from ..redact import redact_text
from ..fixes import load_patterns
from ..rules import Rule
from ..scoring import dedup, fusion, rubric
from ..scoring.cvss import score_finding
from ..util import sha256_text


class FindingBuilder:
    """Turns envelopes into schema-valid findings with recorded reasoning."""

    def __init__(
        self,
        *,
        config,
        rules: dict[str, Rule],
        mappings: dict,
        recon,
        run_id: str,
        started_at: str,
        mode: int = 1,
    ) -> None:
        self.config = config
        self.rules = rules
        self.mappings = mappings
        self.recon = recon
        self.run_id = run_id
        self.started_at = started_at
        self.mode = mode
        self.registry = LanguageRegistry.load()
        self.fix_patterns = load_patterns()
        self.rejected: list[dict] = []

    # -- phase: normalize -------------------------------------------------
    def build(self, envelopes: Iterable[dict]) -> list[dict]:
        findings = [self._from_envelope(envelope) for envelope in envelopes]
        findings = [finding for finding in findings if finding is not None]
        merged = merge_duplicates(findings)
        final: list[dict] = []
        for finding in merged:
            outcome = self._refute(finding)
            if outcome == "refuted":
                self.rejected.append(
                    {
                        "rule_id": finding["rule_id"],
                        "file": finding["location"]["file"],
                        "line": finding["location"]["line_start"],
                        "reason": finding["evidence"]["refutation"]["note"],
                    }
                )
                continue
            self._finalize(finding)
            final.append(finding)
        final.sort(
            key=lambda item: (
                rubric.rank(item["severity"]),
                item["location"]["file"],
                item["location"]["line_start"],
                item["fingerprint"],
            )
        )
        for position, finding in enumerate(final, start=1):
            finding["finding_id"] = f"SR-F-{position:04d}"
        return final

    # -- one envelope -> one candidate finding ----------------------------
    def _from_envelope(self, envelope: dict) -> dict | None:
        rule_id = str(envelope["rule_id"])
        rule = self.rules.get(rule_id)
        if rule is None:
            self.rejected.append(
                {
                    "rule_id": rule_id,
                    "file": envelope["location"]["file"],
                    "line": envelope["location"]["line_start"],
                    "reason": "no shipped rule metadata for this rule_id",
                }
            )
            return None
        category = rule.category
        mapping = self.mappings.get(category)
        if mapping is None:
            self.rejected.append(
                {
                    "rule_id": rule_id,
                    "file": envelope["location"]["file"],
                    "line": envelope["location"]["line_start"],
                    "reason": f"category {category} has no standards mapping",
                }
            )
            return None
        location = envelope["location"]
        path = location["file"]
        snippet = self._snippet(path, location["line_start"], location["line_end"])
        detection_severity = str(envelope.get("severity_raw") or "unknown")
        severity = _stronger(rule.severity, detection_severity)
        reachability, entry_points = self._reachability(path)
        sanitizer = self._sanitizer(path, rule, location["line_start"])
        tier = self.registry.tier(detect_language(Path(path)) or "unknown")
        # A scanner-produced finding is tool-corroborated by definition; the
        # code_evidenced floor is for a model-only finding (§4.6).
        evidence_tier = "tool_corroborated"
        inputs = fusion.FusionInputs(
            evidence_tier=evidence_tier,
            precision_prior=0.82 if rule.coverage_state == "automatic" else 0.55,
            reachability=reachability,
            sanitizer=sanitizer,
            model_assessment=0.5,
            tier=tier,
            llm_only=rule.llm_only,
        )
        confidence = fusion.confidence(inputs)
        cvss = score_finding(rule.cvss_vector)
        target = self.config.target_for(path)
        data_classes = (target or {}).get("data_classes", ["internal"])
        data_mult, _ = rubric.data_multiplier(data_classes)
        asset = rubric.asset_multiplier((target or {}).get("asset_class"))
        exposure = rubric.exposure_multiplier(reachability)
        priority_value = rubric.priority_score(
            cvss["score"], asset=asset, data=data_mult, exposure=exposure
        )
        fingerprint = dedup.fingerprint(
            dedup.FingerprintInputs(
                rule_family=dedup.rule_family(category),
                path=path,
                sink=dedup.infer_sink(snippet, rule.data_flow.get("sinks", [])),
                source_category=dedup.infer_source_category(snippet),
                category=category,
            )
        )
        language = detect_language(Path(path)) or "unknown"
        finding = {
            "finding_id": "SR-F-0000",
            "rule_id": rule_id,
            "category": category,
            "title": rule.name[:160],
            "severity": severity,
            "confidence": confidence,
            "cwe": list(mapping.cwe) or list(rule.cwe),
            "owasp": list(mapping.owasp) or _owasp_2021(rule.owasp),
            "owasp_edition": rule.owasp_edition,
            "asvs": list(mapping.asvs),
            "mapping_verified": mapping.verification_axis("cwe")
            and mapping.verification_axis("owasp"),
            "cvss": cvss,
            "location": {
                "file": path,
                "line_start": int(location["line_start"]),
                "line_end": max(int(location["line_end"]), int(location["line_start"])),
                "snippet": snippet,
                "commit_sha": self.recon.commit_sha,
            },
            "data_flow_path": self._data_flow(envelope, path, location),
            "evidence": {
                "tier": evidence_tier,
                "citations": [
                    {
                        "file": path,
                        "line": int(location["line_start"]),
                        "quote": snippet[:400] or rule.name,
                    }
                ],
                "refutation": {"status": "survived", "note": "no mechanical refutation found"},
                "corroborators": [],
            },
            "impact": self._impact(rule, mapping),
            "exploitability": {
                "reachable": reachability,
                "reachable_from": entry_points,
                "preconditions": self._preconditions(envelope),
            },
            "poc": {"exists": False, "kind": "none", "path": None},
            "remediation": {
                "summary": _remediation(rule),
                "code_snippet": self._fix_snippet(rule),
                "patch_path": None,
                "references": list(rule.references),
                "blocked_reason": None
                if rule.coverage_state == "automatic"
                else "A human must confirm the surrounding authorization logic before a patch is applied.",
            },
            "detected_by": [envelope["scanner"]],
            "created_at": self.started_at,
            "fingerprint": fingerprint,
            "state": "new",
            "language": language,
            "tier": tier,
            "mode": self.mode,
            "target_id": (target or {}).get("id"),
            "priority": {
                "score": priority_value,
                "rank": 1,
                "queue": "backlog",
                "multipliers": {
                    "asset": asset,
                    "data": data_mult,
                    "exposure": exposure,
                },
            },
        }
        return finding

    # -- helpers ----------------------------------------------------------
    def _snippet(self, path: str, start: int, end: int) -> str:
        absolute = self.recon.root / path
        try:
            lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        selected = lines[max(0, start - 1) : max(start, min(end, start + 3))]
        return redact_text("\n".join(line.rstrip() for line in selected))[:400]

    def _reachability(self, path: str) -> tuple[str, list[str]]:
        absolute = self.recon.root / path
        try:
            text = absolute.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "unknown", []
        from .recon import ENTRYPOINT_PATTERNS

        if any(pattern.search(text) for pattern in ENTRYPOINT_PATTERNS):
            return "public", [path]
        if path in self.recon.entrypoints:
            return "public", [path]
        return "unknown", []

    def _sanitizer(self, path: str, rule: Rule, line: int) -> str:
        sanitizers = rule.data_flow.get("sanitizers", [])
        if not sanitizers:
            return "none"
        absolute = self.recon.root / path
        try:
            lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return "uncertain"
        window = "\n".join(lines[: max(line, 1)])
        found = [name for name in sanitizers if name.split(".")[-1] in window]
        return "effective" if found else "none"

    def _data_flow(self, envelope: dict, path: str, location: dict) -> list[dict]:
        steps: list[dict] = []
        for step in envelope.get("dataflow") or []:
            steps.append(
                {
                    "file": str(step.get("file") or path),
                    "line": max(1, int(step.get("line", 1))),
                    "label": step.get("label", "sink"),
                    "code": self._snippet(
                        str(step.get("file") or path), int(step.get("line", 1)), int(step.get("line", 1))
                    )[:400],
                }
            )
        if not steps:
            steps.append(
                {
                    "file": path,
                    "line": int(location["line_start"]),
                    "label": "sink",
                    "code": self._snippet(path, location["line_start"], location["line_end"])[:400],
                }
            )
        return steps

    def _preconditions(self, envelope: dict) -> list[str]:
        preconditions: list[str] = []
        package = envelope.get("package") or {}
        if package:
            if package.get("installed_version"):
                preconditions.append(
                    f"installed version {package['installed_version']} is selected at runtime"
                )
            if not package.get("fixed_versions"):
                preconditions.append("no fixed version is published for this advisory")
        if envelope.get("secret"):
            preconditions.append("the committed credential is still valid")
        return preconditions

    def _impact(self, rule: Rule, mapping) -> str:
        # The rule's own description states the attacker effect; the mapping
        # supplies the class when a rule's description is terse.
        description = " ".join(rule.description.split())
        if len(description) >= 20:
            return description[:400]
        text = (
            f"{mapping.check} gives an attacker the effect described by "
            f"{', '.join(rule.cwe)}."
        )
        return text[:400]

    def _fix_snippet(self, rule: Rule) -> str:
        # The safe pattern is guidance, never a patch: patch_path stays null and
        # the renderer labels the block "manual, not applied".
        pattern = self.fix_patterns.get(rule.id)
        if pattern is None:
            return ""
        return pattern.safe[:2000]

    # -- phase: refute ----------------------------------------------------
    def _refute(self, finding: dict) -> str:
        note = "no mechanical refutation found"
        status = "survived"
        if finding["location"]["snippet"] == "":
            finding["evidence"]["refutation"] = {
                "status": "refuted",
                "note": "citation could not be re-read at the recorded line; withheld",
            }
            return "refuted"
        rule = self.rules[finding["rule_id"]]
        if rule.data_flow.get("sanitizers"):
            absolute = self.recon.root / finding["location"]["file"]
            try:
                lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
                prefix = "\n".join(lines[: finding["location"]["line_start"]])
            except OSError:
                prefix = ""
            for sanitizer in rule.data_flow["sanitizers"]:
                if sanitizer.split(".")[-1] in prefix:
                    finding["evidence"]["refutation"] = {
                        "status": "refuted",
                        "note": f"a declared sanitizer ({sanitizer}) appears before the sink",
                    }
                    return "refuted"
        if rule.coverage_state != "automatic":
            status = "weakened"
            note = (
                "semi-automatic rule: the surrounding authorization or ownership "
                "logic was not verified by a mechanical check"
            )
        finding["evidence"]["refutation"] = {"status": status, "note": note}
        return status

    # -- phase: finalize severity, confidence, cap ------------------------
    def _finalize(self, finding: dict) -> None:
        severity = finding["severity"]
        tier = finding["tier"]
        if tier in ("C", "D"):
            severity = rubric.at_most(severity, "high")
            finding["confidence"] = min(finding["confidence"], fusion.LLM_ONLY_CAP)
        if finding["evidence"]["refutation"]["status"] == "weakened":
            finding["confidence"] = round(min(finding["confidence"], 0.55), 2)
        if severity == "critical" and finding["evidence"]["tier"] == "code_evidenced":
            severity = "high"
            finding["confidence"] = round(min(finding["confidence"], 0.55), 2)
            finding["evidence"]["refutation"] = {
                "status": "weakened",
                "note": "critical severity lacks tool corroboration; demoted to high and marked for validation",
            }
        finding["severity"] = severity
        report_min = str(self.config.get("severity.report_min", "low"))
        if rubric.rank(severity) > rubric.rank(report_min):
            finding["_suppressed"] = "below severity.report_min"


def _stronger(left: str, right: str) -> str:
    left = left if left in rubric.SEVERITY_ORDER else "info"
    right = right if right in rubric.SEVERITY_ORDER else "info"
    return left if rubric.rank(left) <= rubric.rank(right) else right


def _owasp_2021(values: Iterable[str]) -> list[str]:
    return [value for value in values if value.endswith(":2021")]


def _remediation(rule: Rule) -> str:
    text = " ".join(rule.remediation.split())
    if len(text) < 20:
        text = (
            "Apply the remediation in the rule metadata and validate the fix with a "
            "test that reproduces the unsafe path."
        )
    return text[:600]


def merge_duplicates(findings: list[dict]) -> list[dict]:
    """Merge by fingerprint with the rules of §8.5; record divergences."""
    grouped: dict[str, list[dict]] = {}
    for finding in findings:
        grouped.setdefault(finding["fingerprint"], []).append(finding)
    merged: list[dict] = []
    for fingerprint, group in grouped.items():
        group.sort(key=lambda item: item["detected_by"][0])
        survivor = group[0]
        if len(group) == 1:
            merged.append(survivor)
            continue
        detected = sorted({scanner for item in group for scanner in item["detected_by"]})
        strongest = min(
            group,
            key=lambda item: rubric.rank(item["severity"]),
        )
        tiers = [item["evidence"]["tier"] for item in group]
        tier = "tool_corroborated" if len(detected) >= 2 else tiers[0]
        survivor["detected_by"] = detected
        survivor["severity"] = strongest["severity"]
        survivor["evidence"]["tier"] = tier
        survivor["evidence"]["corroborators"] = detected[1:] if len(detected) > 1 else []
        survivor["confidence"] = max(item["confidence"] for item in group)
        survivor["data_flow_path"] = [
            step for item in group for step in item["data_flow_path"]
        ][:12]
        divergences: list[dict] = []
        for field, key in (
            ("severity", lambda item: item["severity"]),
            ("cwe", lambda item: ",".join(item["cwe"])),
            ("line_range", lambda item: f"{item['location']['line_start']}-{item['location']['line_end']}"),
        ):
            values = {
                item["detected_by"][0]: key(item) for item in group
            }
            if len(set(values.values())) > 1:
                divergences.append(
                    {
                        "field": field,
                        "values": [
                            {"source": source, "value": value}
                            for source, value in sorted(values.items())
                        ],
                        "human_note": None,
                    }
                )
        if divergences:
            survivor["divergences"] = divergences
        merged.append(survivor)
    return merged
