"""End-to-end scan orchestration (§4.2, §5.9, §5.11).

The orchestrator is the only place that knows the phase order. Detection is
separated from finishing so a cached run can be re-triaged without re-running a
scanner (``sr triage``) and so a recorded run is exercised by the same code path
as a live one.
"""

from __future__ import annotations

import getpass
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import baseline as baseline_module
from ..adapters import all_adapters
from ..config import Config
from ..errors import AdapterError, ConfigError, ExitCode
from ..manifest import build_manifest, manifest_digest, output_record, prompt_versions, serialized
from ..mappings import load_rows
from ..paths import rules_dir, schema_dir
from .coverage import build_ledger
from ..render.report import (
    build_report,
    render_html,
    render_markdown,
    render_pr_comment,
    render_sarif,
)
from ..rules import load_rules, rule_pack_digest
from ..scoring import triage
from .. import suppressions as suppression_module
from ..util import atomic_write, new_run_id, sha256_text, utc_now
from .findings import FindingBuilder
from .recon import recon as run_recon

RAW_DIR = "raw"
ENVELOPE_CACHE = "envelopes.json"


@dataclass
class ScanOutcome:
    report: dict
    manifest: dict
    exit_code: int = ExitCode.OK
    findings: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    outputs: list[Path] = field(default_factory=list)

    @property
    def manifest_sha256(self) -> str:
        return sha256_text(serialized(self.manifest))


@dataclass
class DetectionResult:
    envelopes: list[dict] = field(default_factory=list)
    applied: list[str] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    truncated: bool = False


def _counters(envelopes: int, findings: list[dict], rejected: list[dict], truncated: bool) -> dict:
    return {
        "scanner_findings": envelopes,
        "findings": len(findings),
        "rejected": len(rejected),
        "tokens_in": 0,
        "tokens_out": 0,
        "cost_usd": 0.0,
        "truncated": truncated,
    }


def _scanner_lock_digest() -> str:
    lock = Path(__file__).resolve().parents[3] / "tools" / "versions.lock.json"
    if lock.is_file():
        return sha256_text(lock.read_text(encoding="utf-8"))
    return sha256_text("no-lock")


def _model_record(config: Config) -> dict:
    return {
        "provider": str(config.get("llm.provider", "none")),
        "model": str(config.get("llm.model", "none")),
        "temperature": float(config.get("llm.temperature", 0)),
        "snapshot_id": None,
    }


def _gate(report: dict, config: Config, *, diff_only: bool) -> int:
    fail_on = set(config.get("severity.gate_fail_on", ["critical", "high"]))
    minimum = float(config.get("severity.gate_min_confidence", 0.7))
    if any(
        finding["severity"] in fail_on
        and finding["confidence"] >= minimum
        and (not diff_only or finding["state"] == "new")
        for finding in report["findings"]
    ):
        return ExitCode.GATE_FAILED
    if any(error["code"] == "partial_run" for error in report["errors"]):
        return ExitCode.PIPELINE_ERROR
    return ExitCode.OK


def _operator() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def detect(
    config: Config,
    recon,
    *,
    profile: str,
    recorded_dir: Path | None,
    run_id: str,
) -> DetectionResult:
    """Run every applicable adapter, or parse a recorded scanner directory."""
    result = DetectionResult()
    adapters = all_adapters()
    if recorded_dir is not None:
        for path in sorted(Path(recorded_dir).glob("*.json")):
            adapter = next((item for item in adapters if item.name == path.stem), None)
            if adapter is None:
                continue
            parsed = adapter.parse_file(path, run_id)
            result.applied.append(adapter.name)
            result.envelopes.extend(parsed.envelopes)
        if not result.applied:
            result.errors.append(
                {
                    "stage": "analyze",
                    "code": "no_recorded_output",
                    "message": f"no recognised scanner JSON under {recorded_dir}",
                }
            )
            result.truncated = True
        return result

    for adapter in adapters:
        if profile == "secrets" and adapter.name not in ("gitleaks", "trufflehog"):
            continue
        if profile == "iac":
            result.skipped.append(
                {
                    "analyzer": adapter.name,
                    "reason": (
                        "profile 'iac' runs policy engines only; Checkov, Trivy, and "
                        "KICS arrive in v0.2.0"
                    ),
                }
            )
            continue
        try:
            parsed = adapter.run(recon.root, config, config.output_dir())
        except AdapterError as error:
            result.errors.append(error.as_error())
            result.skipped.append({"analyzer": adapter.name, "reason": error.code})
            result.truncated = True
            continue
        except Exception as error:  # noqa: BLE001 - degrade, never crash the run
            # An unclassified failure is still a shape or runtime change: the
            # finding set from this scanner is unknown, so the run is partial
            # and the gate cannot pass. A crash here would produce no report at
            # all and the missing coverage would never be disclosed.
            result.errors.append(
                {
                    "stage": "analyze",
                    "code": "scanner_failed",
                    "message": f"{adapter.name}: {error!r}",
                }
            )
            result.skipped.append(
                {"analyzer": adapter.name, "reason": "unexpected failure"}
            )
            result.truncated = True
            continue
        if not parsed.ran:
            result.skipped.append(
                {
                    "analyzer": adapter.name,
                    "reason": parsed.skipped_reason or "unavailable",
                }
            )
            result.errors.extend(parsed.errors)
            continue
        result.applied.append(adapter.name)
        result.envelopes.extend(parsed.envelopes)
        for error in parsed.errors:
            result.errors.append(error)
            result.truncated = True

    if not (Path(__file__).resolve().parents[3] / "tools" / "versions.lock.json").is_file():
        result.errors.append(
            {
                "stage": "bootstrap",
                "code": "scanner_lock_missing",
                "message": (
                    "tools/versions.lock.json is absent; write it with "
                    "scripts/bootstrap.py --write-lock on a machine that has the scanners"
                ),
            }
        )
    if not result.applied:
        result.errors.append(
            {
                "stage": "bootstrap",
                "code": "no_scanner_available",
                "message": (
                    "no scanner binary is installed; the run is Mode 0 and reports "
                    "coverage only, never a clean bill"
                ),
            }
        )
    return result


def finish(
    config: Config,
    recon,
    *,
    run_id: str,
    started_at: str,
    operator: str,
    detection: DetectionResult,
    diff_only: bool = False,
) -> ScanOutcome:
    """Normalize, refute, score, report, and write every artifact."""
    rules = load_rules(rules_dir())
    mappings = load_rows(verified=True)
    errors = list(detection.errors)
    applied = list(detection.applied)
    skipped = list(detection.skipped)
    envelopes = list(detection.envelopes)
    truncated = detection.truncated

    output_dir = config.output_dir()
    output_dir.mkdir(parents=True, exist_ok=True)
    # Schemas are contracts (§9): every artefact is validated *before* it is
    # written, so a contract failure can never leave a report a reader might
    # consume with no manifest to verify it against.
    from ..schema import validate_document

    for envelope_ in envelopes:
        validate_document(envelope_, schema_dir(), "envelope.schema.json")
    # The raw envelope cache is the input to `sr triage`; it is schema-validated
    # before it is written, so a later re-triage cannot read a broken cache.
    atomic_write(
        output_dir / RAW_DIR / ENVELOPE_CACHE,
        json.dumps(envelopes, indent=2) + "\n",
    )

    builder = FindingBuilder(
        config=config,
        rules=rules,
        mappings=mappings,
        recon=recon,
        run_id=run_id,
        started_at=started_at,
        mode=0 if not applied else 1,
    )
    findings = builder.build(envelopes)
    rejected = builder.rejected

    suppressions, suppression_errors = suppression_module.load(config, recon.root)
    errors.extend(suppression_errors)
    applied_suppressions: list[dict] = []
    kept: list[dict] = []
    for finding in findings:
        match = next(
            (item for item in suppressions if suppression_module.matches(item, finding)),
            None,
        )
        if match is not None:
            applied_suppressions.append(
                {
                    "rule_id": match.rule_id,
                    "path": match.path,
                    "reason": match.reason,
                    "owner": match.owner,
                    "expires": match.expires,
                    "source": match.source,
                }
            )
            continue
        kept.append(finding)

    baseline_file = baseline_module.baseline_path(config, recon.root)
    baseline = baseline_module.load(baseline_file)
    if config.get("repo.baseline_ref") and baseline is None:
        raise ConfigError(
            "baseline_not_found",
            f"baseline {baseline_file} does not exist; create it with `sr baseline init`",
        )
    state_counts = baseline_module.apply_states(kept, baseline)
    if diff_only and baseline is None:
        raise ConfigError(
            "diff_without_baseline",
            "a diff-scoped run needs a baseline: no statement about change safety "
            "is possible without one",
        )

    rankable = [finding for finding in kept if not finding.get("_suppressed")]
    triage.rank_findings(rankable, config)
    suppressed_marker = [finding for finding in kept if finding.get("_suppressed")]
    for finding in kept:
        finding.pop("_suppressed", None)

    finished_at = utc_now()
    counters = _counters(len(envelopes), kept, rejected, truncated)
    run_block = {
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "operator": operator,
        "repo": {
            "root": str(recon.root),
            "vcs": recon.vcs,
            "commit_sha": recon.commit_sha,
            "dirty": recon.dirty,
            "baseline_ref": recon.baseline_ref,
        },
        "mode": 0 if not applied else 1,
        "config_hash": config.hash(),
        "rule_pack_digest": rule_pack_digest(),
        "scanner_lock_digest": _scanner_lock_digest(),
        "prompt_template_versions": prompt_versions(),
        "model": _model_record(config),
        "detected_languages": sorted(
            recon.languages.values(), key=lambda item: item["language"]
        ),
        "counters": counters,
    }

    manifest = build_manifest(
        run_id=run_id,
        started_at=started_at,
        finished_at=finished_at,
        operator=operator,
        config=config,
        recon=recon,
        rule_pack_digest=run_block["rule_pack_digest"],
        scanner_lock_digest=run_block["scanner_lock_digest"],
        model=run_block["model"],
        chunks=recon.chunks,
        outputs=[],
        counters={key: value for key, value in counters.items() if key != "truncated"},
        errors=errors,
    )

    extra_limitations: list[str] = []
    if baseline is not None:
        extra_limitations.append(
            f"Compared with baseline {baseline_file} (created {baseline.created_at}, "
            f"commit {baseline.commit_sha or 'unknown'}): {state_counts['new']} new, "
            f"{state_counts['existing']} existing, {state_counts['fixed']} fixed."
        )
        if diff_only:
            errors.append(
                {
                    "stage": "report",
                    "code": "diff_scoped",
                    "message": (
                        "diff-scoped run: only new findings can fail the gate; "
                        "existing findings are reported for context"
                    ),
                }
            )
    if suppressed_marker:
        errors.append(
            {
                "stage": "report",
                "code": "below_report_threshold",
                "message": (
                    f"{len(suppressed_marker)} finding(s) below severity.report_min "
                    "are in findings.json but not the report"
                ),
            }
        )

    report = build_report(
        run=run_block,
        findings=kept,
        rejected=rejected,
        suppressions=applied_suppressions,
        errors=errors,
        recon=recon,
        rules=rules,
        mappings=mappings,
        analyzers_applied=applied or ["none"],
        analyzers_skipped=skipped,
        config=config,
        started_at=started_at,
        finished_at=finished_at,
        manifest_sha256=manifest_digest(manifest),
        partial=truncated,
        extra_states={"fixed": state_counts.get("fixed", 0)},
        extra_limitations=extra_limitations,
    )
    validate_document(report, schema_dir(), "report.schema.json")
    # The gate is computed once, before any artefact is written, so the SARIF
    # invocation records the same exit code the process returns (§9.4, §12.4).
    gate_code = _gate(report, config, diff_only=diff_only)

    outputs: list[Path] = []
    coverage_path = output_dir / "coverage.json"
    ledger = build_ledger(
        recon,
        applied=applied,
        skipped=skipped,
        rules=rules,
        mode=1 if applied else 0,
    )
    atomic_write(coverage_path, json.dumps(ledger, indent=2) + "\n")
    outputs.append(coverage_path)
    formats = list(config.get("output.formats", ["json", "markdown", "sarif"]))
    findings_path = output_dir / "findings.json"
    atomic_write(findings_path, json.dumps(kept, indent=2) + "\n")
    outputs.append(findings_path)
    if "json" in formats:
        report_path = output_dir / "report.json"
        atomic_write(report_path, json.dumps(report, indent=2) + "\n")
        outputs.append(report_path)
    if "markdown" in formats:
        markdown_path = output_dir / "report.md"
        atomic_write(markdown_path, render_markdown(report))
        outputs.append(markdown_path)
        comment_path = output_dir / "pr-comment.md"
        atomic_write(comment_path, render_pr_comment(report))
        outputs.append(comment_path)
    if "sarif" in formats:
        sarif_path = output_dir / "report.sarif"
        atomic_write(
            sarif_path,
            json.dumps(render_sarif(report, exit_code=gate_code), indent=2) + "\n",
        )
        outputs.append(sarif_path)
    if "html" in formats:
        html_path = output_dir / "report.html"
        atomic_write(html_path, render_html(report))
        outputs.append(html_path)

    manifest["outputs"] = [output_record(path) for path in outputs]
    manifest_path = output_dir / "manifest.json"
    atomic_write(manifest_path, serialized(manifest))
    outputs.append(manifest_path)

    validate_document(manifest, schema_dir(), "manifest.schema.json")

    outcome = ScanOutcome(report=report, manifest=manifest, findings=kept, rejected=rejected)
    outcome.outputs = outputs
    outcome.exit_code = gate_code
    return outcome


def run_scan(
    config: Config,
    *,
    recorded_dir: Path | None = None,
    profile: str = "full",
    operator: str | None = None,
    run_id: str | None = None,
) -> ScanOutcome:
    if profile == "diff" and not config.get("repo.baseline_ref"):
        raise ConfigError(
            "diff_without_baseline",
            "profile 'diff' needs --baseline: no statement about change safety is "
            "possible without a baseline",
        )
    run_id = run_id or new_run_id()
    started_at = utc_now()
    operator = operator or _operator()
    recon = run_recon(config)
    detection = detect(
        config, recon, profile=profile, recorded_dir=recorded_dir, run_id=run_id
    )
    diff_only = profile == "diff" or bool(config.get("scope.diff_only"))
    return finish(
        config,
        recon,
        run_id=run_id,
        started_at=started_at,
        operator=operator,
        detection=detection,
        diff_only=diff_only,
    )


def run_triage(
    config: Config, run_dir: Path, *, operator: str | None = None
) -> ScanOutcome:
    """Re-run normalization, refutation, scoring, and the report from cache."""
    manifest_path = Path(run_dir) / "manifest.json"
    cache = Path(run_dir) / RAW_DIR / ENVELOPE_CACHE
    if not manifest_path.is_file() or not cache.is_file():
        raise ConfigError(
            "cache_missing",
            f"{run_dir} has no manifest.json and raw/envelopes.json; run `sr scan` first",
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    envelopes = json.loads(cache.read_text(encoding="utf-8"))
    config.set("repo.root", manifest["repo"]["root"])
    config.set("repo.commit", manifest["repo"].get("commit_sha"))
    recon = run_recon(config, Path(manifest["repo"]["root"]))
    detection = DetectionResult(
        envelopes=envelopes,
        applied=sorted({str(envelope["scanner"]) for envelope in envelopes}),
    )
    # Re-triage does not run analyzers, so carry the original skip reasons into
    # the rebuilt coverage ledger instead of dropping them.
    previous_coverage = Path(run_dir) / "coverage.json"
    if previous_coverage.is_file():
        try:
            ledger = json.loads(previous_coverage.read_text(encoding="utf-8"))
            detection.skipped = list((ledger.get("analyzers") or {}).get("skipped") or [])
        except json.JSONDecodeError:
            pass
    return finish(
        config,
        recon,
        run_id=str(manifest.get("run_id") or new_run_id()),
        started_at=utc_now(),
        operator=operator or _operator(),
        detection=detection,
        diff_only=bool(config.get("scope.diff_only")),
    )
