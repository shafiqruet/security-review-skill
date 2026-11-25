"""Report assembly and rendering (§9.2, §9.3, §9.4).

The JSON report is the contract; Markdown and SARIF are renderings of it. A
reader who consumes only one has the same information, so the renderer never
computes a number that the JSON does not carry.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .. import __version__
from ..scoring import rubric
from ..util import sha256_text

SEVERITY_LABELS = ("critical", "high", "medium", "low", "info")

#: Secure-by-design precedence from §2.7: eliminate, isolate, constrain,
#: centralise, fix instances, practice.
STRATEGY = {
    "MAP-001": "eliminate",
    "MAP-002": "eliminate",
    "MAP-003": "eliminate",
    "MAP-004": "eliminate",
    "MAP-005": "centralise",
    "MAP-006": "centralise",
    "MAP-007": "centralise",
    "MAP-008": "centralise",
    "MAP-009": "eliminate",
    "MAP-010": "constrain",
    "MAP-011": "centralise",
    "MAP-012": "centralise",
    "MAP-013": "centralise",
    "MAP-014": "centralise",
    "MAP-015": "constrain",
    "MAP-016": "eliminate",
    "MAP-017": "fix_instances",
    "MAP-018": "constrain",
    "MAP-019": "constrain",
    "MAP-020": "constrain",
    "MAP-021": "centralise",
    "MAP-022": "centralise",
    "MAP-023": "eliminate",
    "MAP-024": "eliminate",
    "MAP-025": "constrain",
    "MAP-026": "constrain",
    "MAP-027": "constrain",
    "MAP-028": "centralise",
    "MAP-029": "eliminate",
    "MAP-030": "eliminate",
    "MAP-031": "eliminate",
}


def build_report(
    *,
    run: dict[str, Any],
    findings: list[dict],
    rejected: list[dict],
    suppressions: list[dict],
    errors: list[dict],
    recon,
    rules: dict,
    mappings: dict,
    analyzers_applied: list[str],
    analyzers_skipped: list[dict],
    config,
    started_at: str,
    finished_at: str,
    manifest_sha256: str = "0" * 64,
    partial: bool = False,
    extra_states: dict[str, int] | None = None,
    extra_limitations: list[str] | None = None,
) -> dict[str, Any]:
    delivered = [finding for finding in findings if not finding.get("_suppressed")]
    suppressed_for_confidence = [
        finding for finding in findings if finding.get("_suppressed")
    ]
    by_severity = Counter(finding["severity"] for finding in delivered)
    by_state = Counter(finding["state"] for finding in delivered)
    by_language = Counter(finding["language"] for finding in delivered)
    gate_confidence = float(config.get("severity.gate_min_confidence", 0.7))
    llm_only = sum(1 for finding in delivered if finding["detected_by"] == ["llm"])
    needs_validator = sum(
        1 for finding in delivered if finding["confidence"] < gate_confidence
    )
    top = max(delivered, key=lambda item: item["priority"]["score"], default=None)
    critical = by_severity.get("critical", 0)
    high = by_severity.get("high", 0)
    if critical:
        headline = (
            f"{critical} critical and {high} high findings were reproduced from "
            "evidence read in this run; the top one is listed first."
        )
    elif high:
        headline = (
            f"No critical findings were reproduced; {high} high findings need "
            "scheduling, and the coverage block names what was not examined."
        )
    elif delivered:
        headline = (
            f"{len(delivered)} findings were reproduced; none is critical or high, "
            "and the coverage block names what was not examined."
        )
    else:
        headline = (
            "No findings were reproduced in the coverage described below. This is "
            "a statement about the analysis performed, not about the codebase."
        )
    limitations = [
        "Absence of findings is evidence of coverage, not proof that the codebase is free of weaknesses.",
    ]
    limitations.extend(extra_limitations or [])
    if partial:
        limitations.append(
            "This run is incomplete; a gate never passes on an incomplete run (§5.11)."
        )
    for analyzer in analyzers_skipped:
        limitations.append(
            f"{analyzer['analyzer']} did not run: {analyzer['reason']}."
        )
    if any(
        finding["cvss"]["metrics"].get("score_source") == "cvss_v3_1_fallback"
        for finding in delivered
    ):
        limitations.append(
            "The CVSS v4.0 lookup table is unavailable in this environment; the "
            "primary score is the exact v3.1 score of the derived vector, and "
            "cvss.metrics.score_source records the substitution."
        )

    errors = list(errors)
    if partial:
        errors.append(
            {
                "stage": "report",
                "code": "partial_run",
                "message": "the run did not complete every phase; the gate cannot pass",
            }
        )

    report = {
        "schema_version": "1.0",
        "run": run,
        "verdict": {
            "headline": headline[:400],
            "top_risk": (
                f"{top['finding_id']} · {top['title']} at {top['location']['file']}:{top['location']['line_start']}"
                if top
                else "No reproduced finding is available to rank."
            )[:300],
            "next_action": (
                f"Fix {top['finding_id']} ({top['severity']}) first: {top['remediation']['summary'][:200]}"
                if top
                else "Expand coverage: install the scanners named under Coverage and re-run."
            )[:300],
            "limitations": limitations,
            "asserts_secure": False,
        },
        "summary": {
            "total": len(delivered),
            "by_severity": {label: by_severity.get(label, 0) for label in SEVERITY_LABELS},
            "by_state": {
                label: max(by_state.get(label, 0), (extra_states or {}).get(label, 0))
                for label in ("new", "existing", "fixed", "unknown")
            },
            "by_language": dict(sorted(by_language.items())),
            "llm_only_count": llm_only,
            "needs_validator_count": needs_validator,
            "suppressed_count": len(suppressed_for_confidence)
            + sum(1 for _ in suppressions),
        },
        "coverage": {
            "files_total": recon.files_total,
            "files_analyzed": recon.files_analyzed,
            "loc_analyzed": recon.loc_analyzed,
            "entrypoints": recon.entrypoints,
            "rules_run": sorted(rules),
            "analyzers_applied": analyzers_applied,
            "analyzers_skipped": analyzers_skipped,
            "excluded": recon.excluded,
        },
        "findings": delivered,
        "remediation_plan": {"queues": _queues(delivered)},
        "improvements": _improvements(delivered, mappings),
        "control_coverage": _control_coverage(delivered, mappings),
        "suppressions": suppressions,
        "errors": errors,
        "attestation": {
            "manifest_sha256": manifest_sha256,
            "signature_alg": "ed25519",
            "key_id": "unsigned",
            "signature": "",
        },
    }
    return report


def _queues(findings: list[dict]) -> list[dict]:
    buckets: dict[str, list[str]] = {
        "do_now": [],
        "do_next": [],
        "plan": [],
        "backlog": [],
    }
    effort = {"do_now": "small", "do_next": "medium", "plan": "medium", "backlog": "large"}
    for finding in sorted(findings, key=lambda item: item["priority"]["rank"]):
        buckets[finding["priority"]["queue"]].append(finding["finding_id"])
    return [
        {"queue": queue, "finding_ids": buckets[queue], "effort": effort[queue]}
        for queue in ("do_now", "do_next", "plan", "backlog")
    ]


def _improvements(findings: list[dict], mappings: dict) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for finding in findings:
        groups.setdefault(finding["category"], []).append(finding)
    improvements: list[dict] = []
    for position, category in enumerate(
        sorted(groups, key=lambda key: (-len(groups[key]), key)), start=1
    ):
        group = groups[category]
        mapping = mappings.get(category)
        if mapping is None:
            continue
        strategy = STRATEGY.get(category, "fix_instances")
        improvements.append(
            {
                "id": f"SR-IMP-{position:03d}",
                "title": f"Remove the {mapping.check.lower()} class from the codebase",
                "strategy": strategy,
                "weakness_classes": [category],
                "discharges": len(group),
                "impact": (
                    f"Removing the {mapping.check.lower()} class closes "
                    f"{len(group)} finding(s) and the pattern that produced them."
                )[:300],
                "effort": "small" if len(group) <= 2 else "medium",
                "cwe": list(mapping.cwe),
                "owasp": list(mapping.owasp),
                "owasp_edition": "2021",
                "mapping_verified": mapping.verification_axis("cwe")
                and mapping.verification_axis("owasp"),
            }
        )
        if len(improvements) == 10:
            break
    return improvements


def _control_coverage(findings: list[dict], mappings: dict) -> list[dict]:
    rows: list[dict] = []
    used: dict[str, list[str]] = {}
    for finding in findings:
        used.setdefault(finding["category"], []).append(finding["finding_id"])
    axes = (
        ("cwe", "cwe"),
        ("owasp", "owasp-top10"),
        ("asvs", "asvs"),
        ("pci", "pci-dss"),
        ("soc2", "soc2"),
        ("iso27001", "iso27001"),
    )
    for category in sorted(used):
        mapping = mappings.get(category)
        if mapping is None:
            continue
        for axis, standard in axes:
            verified = mapping.verification_axis(axis)
            for identifier in mapping.ids(axis):
                rows.append(
                    {
                        "control": str(identifier),
                        "standard": standard,
                        "state": (
                            "covered" if verified and used[category] else "not_assessed"
                        )
                        if verified
                        else "not_assessed",
                        "finding_ids": used[category] if verified else [],
                        "verified": verified,
                    }
                )
    return rows


# -- Markdown ---------------------------------------------------------------
def render_markdown(report: dict[str, Any]) -> str:
    run = report["run"]
    verdict = report["verdict"]
    summary = report["summary"]
    coverage = report["coverage"]
    findings = report["findings"]
    repo_name = run["repo"]["root"].rstrip("/").split("/")[-1] or "repository"
    duration = _duration(run.get("started_at"), run.get("finished_at"))
    lines: list[str] = []
    lines.append(f"# Security Review — {repo_name}")
    lines.append("")
    lines.append(
        f"**Commit** `{run['repo']['commit_sha'] or 'uncommitted'}` · "
        f"**Reviewed** {run['finished_at']} · **Mode** {run['mode']} · "
        f"**Duration** {duration}"
    )
    lines.append(
        f"**Scope** {coverage['files_analyzed']} files analysed of {coverage['files_total']} · "
        f"{coverage['loc_analyzed']} lines · {len(coverage['entrypoints'])} entry points · "
        f"{len(run['detected_languages'])} languages"
    )
    lines.append("")
    lines.append(verdict["headline"])
    lines.append("")
    lines.append(f"**Top risk:** {verdict['top_risk']}")
    lines.append(f"**Do this first:** {verdict['next_action']}")
    lines.append("")
    lines.append(
        "> This report covers what is listed under Coverage. "
        + " ".join(verdict["limitations"])
    )
    lines.append("")
    lines.append("## Findings at a glance")
    lines.append("")
    lines.append("| Severity | Count | Gate |")
    lines.append("| --- | ---: | --- |")
    gates = {
        "critical": "Fails the pipeline",
        "high": "Fails the pipeline",
        "medium": "Reported",
        "low": "Reported",
        "info": "Reported",
    }
    for severity in SEVERITY_LABELS:
        lines.append(
            f"| {severity.title()} | {summary['by_severity'][severity]} | {gates[severity]} |"
        )
    lines.append("")
    lines.append("## Risk heatmap")
    lines.append("")
    lines.append("| Severity \\ Exposure | Internet, unauthenticated | Authenticated | Internal | Local |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for severity in SEVERITY_LABELS[:4]:
        row = [severity.title()]
        for reach in ("public", "authenticated", "internal", "local"):
            count = sum(
                1
                for finding in findings
                if finding["severity"] == severity
                and finding["exploitability"]["reachable"] == reach
            )
            row.append(str(count))
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    lines.append("| ID | Severity | Priority | Title | Location | CWE |")
    lines.append("| --- | --- | ---: | --- | --- | --- |")
    for finding in sorted(findings, key=lambda item: item["priority"]["rank"]):
        lines.append(
            f"| {finding['finding_id']} | {finding['severity']} | "
            f"{finding['priority']['score']:.1f} | {finding['title']} | "
            f"`{finding['location']['file']}:{finding['location']['line_start']}` | "
            f"{', '.join(finding['cwe'])} |"
        )
    if not findings:
        lines.append("| — | — | — | No findings reproduced | — | — |")
    lines.append("")
    for finding in sorted(findings, key=lambda item: item["priority"]["rank"]):
        lines.extend(_markdown_finding(finding))
    lines.append("## Remediation plan")
    lines.append("")
    by_id = {finding["finding_id"]: finding for finding in findings}
    for queue in report["remediation_plan"]["queues"]:
        lines.append(f"### {queue['queue'].replace('_', ' ').title()}")
        lines.append("")
        if not queue["finding_ids"]:
            lines.append("_None._")
        else:
            lines.append("| Finding | Title | Effort | Owner |")
            lines.append("| --- | --- | --- | --- |")
            for finding_id in queue["finding_ids"]:
                finding = by_id.get(finding_id)
                if finding is None:
                    continue
                lines.append(
                    f"| {finding_id} | {finding['title']} | {queue['effort']} | "
                    f"{finding['target_id'] or 'unassigned'} |"
                )
        lines.append("")
    lines.append("## Improvement recommendations")
    lines.append("")
    lines.append("| # | Recommendation | Strategy | Findings addressed | Effort |")
    lines.append("| --- | --- | --- | ---: | --- |")
    for improvement in report["improvements"]:
        lines.append(
            f"| {improvement['id']} | {improvement['title']} | {improvement['strategy']} | "
            f"{improvement['discharges']} | {improvement['effort']} |"
        )
    if not report["improvements"]:
        lines.append("| — | No category-level recommendation yet | — | 0 | — |")
    lines.append("")
    lines.append("## Coverage")
    lines.append("")
    lines.append("| Language | Tier | Files | Lines | Analyzers applied | Notes |")
    lines.append("| --- | --- | ---: | ---: | --- | --- |")
    for language in run["detected_languages"]:
        lines.append(
            f"| {language['language']} | {language['tier']} | {language['files']} | "
            f"{language['loc']} | {', '.join(language['tools']) or '—'} | "
            f"{'tier overridden' if language.get('overridden') else ''} |"
        )
    skipped = coverage["analyzers_skipped"]
    lines.append("")
    lines.append(
        "**Analyzers not applied:** "
        + (", ".join(f"{item['analyzer']} ({item['reason']})" for item in skipped) or "none")
    )
    lines.append(
        f"**Files excluded:** {len(coverage['excluded'])} "
        "(reasons are recorded in the JSON report)"
    )
    lines.append("")
    lines.append("## Suppressions")
    lines.append("")
    lines.append("| Rule | Path | Reason | Owner | Expires |")
    lines.append("| --- | --- | --- | --- | --- |")
    for suppression in report["suppressions"]:
        lines.append(
            f"| {suppression['rule_id']} | {suppression['path']} | {suppression['reason']} | "
            f"{suppression['owner']} | {suppression['expires']} |"
        )
    if not report["suppressions"]:
        lines.append("| — | — | No suppressions | — | — |")
    lines.append("")
    lines.append("## Methodology and appendix")
    lines.append("")
    lines.append("- Pipeline: recon, map, analyze, verify, report, remediate (§4.2)")
    lines.append("- Scanners: " + ", ".join(coverage["analyzers_applied"]) if coverage["analyzers_applied"] else "- Scanners: none (Mode 0)")
    lines.append(f"- Rule pack digest: `{run['rule_pack_digest']}`")
    lines.append(f"- Scanner lock digest: `{run['scanner_lock_digest']}`")
    lines.append(
        f"- Model: {run['model']['provider']}/{run['model']['model']} at temperature "
        f"{run['model']['temperature']}; templates {run['prompt_template_versions']}"
    )
    lines.append(f"- Configuration hash: `{run['config_hash']}`")
    lines.append(
        f"- Suppressed and rejected findings: {run['counters']['rejected']} recorded in `triage/rejected.json`"
    )
    lines.append(
        "- Detection assignment: §2.8 states how each weakness class is detected"
    )
    lines.append(
        f"- Attestation: unsigned run; digests cover manifest "
        f"`{report['attestation']['manifest_sha256']}` (Ed25519 signing is a later stage)"
    )
    lines.append("")
    return "\n".join(lines)


def _duration(started_at: str | None, finished_at: str | None) -> str:
    if not started_at or not finished_at:
        return ""
    from ..util import parse_timestamp

    try:
        seconds = (parse_timestamp(finished_at) - parse_timestamp(started_at)).total_seconds()
    except ValueError:
        return ""
    return f"{seconds:.1f}s"


def _markdown_finding(finding: dict) -> list[str]:
    cvss = finding["cvss"]
    lines = [
        f"### {finding['finding_id']} · {finding['severity']} · {finding['title']}",
        "",
        f"**Location** `{finding['location']['file']}:{finding['location']['line_start']}-"
        f"{finding['location']['line_end']}` · **Confidence** {finding['confidence']} · "
        f"**Evidence** {finding['evidence']['tier']}",
        f"**CWE** {', '.join(finding['cwe'])} · **OWASP** {', '.join(finding['owasp'])} "
        f"({finding['owasp_edition']}) · **CVSS v4.0** {cvss['vector']} ({cvss['score']}) · "
        f"**CVSS v3.1** {cvss['v3_1']['vector']} ({cvss['v3_1']['score']})",
        f"**Priority** {finding['priority']['score']} ({finding['priority']['queue']}) · "
        f"**Detected by** {', '.join(finding['detected_by'])}",
        "",
        "**What an attacker can do**",
        "",
        finding["impact"],
        "",
        "**How it is reachable**",
        "",
        "Reachability: "
        + finding["exploitability"]["reachable"]
        + " ("
        + (
            "reachable from " + ", ".join(finding["exploitability"]["reachable_from"])
            if finding["exploitability"]["reachable_from"]
            else "no entry point was confirmed in the cited file"
        )
        + ")",
        "",
        "**Data flow**",
        "",
        "```text",
    ]
    for step in finding["data_flow_path"]:
        lines.append(f"{step['label']}: {step['file']}:{step['line']}  {step['code']}")
    lines.extend(
        [
            "```",
            "",
            "**Evidence**",
            "",
            f"```{finding['language']}",
            finding["location"]["snippet"],
            "```",
            "",
            "**Fix**",
            "",
            finding["remediation"]["summary"],
            "",
        ]
    )
    if finding["remediation"]["patch_path"]:
        lines.extend(["```diff", finding["remediation"]["code_snippet"], "```", ""])
    elif finding["remediation"]["code_snippet"]:
        lines.extend(
            [
                "**Manual safe pattern (not applied)**",
                "",
                f"```{finding['language']}",
                finding["remediation"]["code_snippet"],
                "```",
                "",
                "_The review never edits the repository; adapt this pattern and run the regression test._",
                "",
            ]
        )
    else:
        lines.append("_No validated patch is attached; apply the remediation manually._")
        lines.append("")
    if finding["remediation"]["blocked_reason"]:
        lines.append(f"**Decision needed:** {finding['remediation']['blocked_reason']}")
        lines.append("")
    lines.extend(
        [
            "**Verification**",
            "",
            f"- Human decision needed: {'yes' if finding['confidence'] < 0.7 else 'no'}",
            "- A regression test that reproduces the unsafe path must fail before the fix and pass after it.",
            "",
            "---",
            "",
        ]
    )
    return lines


# -- SARIF ------------------------------------------------------------------
def render_sarif(report: dict[str, Any], exit_code: int | None = None) -> dict[str, Any]:
    """SARIF 2.1.0. The pipeline gate's exit code is recorded in
    ``invocations[0].exitCode`` when the caller knows it (§9.4, §12.4)."""
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for finding in report["findings"]:
        rules.setdefault(
            finding["rule_id"],
            {
                "id": finding["rule_id"],
                "name": finding["title"][:100],
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding["impact"]},
                "helpUri": finding["remediation"]["references"][0]
                if finding["remediation"]["references"]
                else "https://cwe.mitre.org/",
                "properties": {
                    "tags": list(finding["cwe"]) + list(finding["owasp"]),
                    "precision": "high"
                    if finding["confidence"] >= 0.7
                    else "medium",
                },
            },
        )
        level = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }.get(finding["severity"], "note")
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": level,
                "message": {"text": finding["impact"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding["location"]["file"],
                                "uriBaseId": "SRCROOT",
                            },
                            "region": {
                                "startLine": finding["location"]["line_start"],
                                "endLine": finding["location"]["line_end"],
                                "snippet": {
                                    "text": finding["location"]["snippet"]
                                },
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "securityReviewFingerprint/v1": finding["fingerprint"]
                },
                "properties": {
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                    "priority": finding["priority"]["score"],
                    "queue": finding["priority"]["queue"],
                    "cvss_v4_0": finding["cvss"]["vector"],
                    "cvss_v4_0_score": finding["cvss"]["score"],
                    "cvss_v3_1": finding["cvss"]["v3_1"]["vector"],
                    "evidence_tier": finding["evidence"]["tier"],
                    "detected_by": finding["detected_by"],
                },
            }
        )
    run = report["run"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "security-review",
                        "version": __version__,
                        "informationUri": "https://github.com/shafiqruet/security-review-skill",
                        "rules": sorted(rules.values(), key=lambda item: item["id"]),
                    }
                },
                "automationDetails": {"id": run["run_id"]},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not report["errors"],
                        "startTimeUtc": run["started_at"],
                        "endTimeUtc": run["finished_at"],
                        **(
                            {"exitCode": int(exit_code)}
                            if exit_code is not None
                            else {}
                        ),
                        "toolExecutionNotifications": [
                            {
                                "level": "warning",
                                "message": {"text": error["message"]},
                            }
                            for error in report["errors"]
                        ],
                    }
                ],
                "properties": {
                    "configHash": run["config_hash"],
                    "rulePackDigest": run["rule_pack_digest"],
                    "scannerLockDigest": run["scanner_lock_digest"],
                    "mode": run["mode"],
                },
            }
        ],
    }


def render_pr_comment(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"## Security review · {report['run']['repo']['root'].split('/')[-1]} · "
        f"{report['run']['repo']['commit_sha'] or 'uncommitted'}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in SEVERITY_LABELS:
        lines.append(f"| {severity.title()} | {summary['by_severity'][severity]} |")
    lines.append("")
    for finding in sorted(
        report["findings"], key=lambda item: item["priority"]["rank"]
    )[:10]:
        lines.extend(
            [
                f"### {finding['severity'].title()} · {finding['title']}",
                "",
                f"`{finding['location']['file']}:{finding['location']['line_start']}` · "
                f"{', '.join(finding['cwe'])} · confidence {finding['confidence']}",
                "",
                finding["remediation"]["summary"],
                "",
            ]
        )
    if not report["findings"]:
        lines.append("No findings were reproduced in the coverage below.")
        lines.append("")
    lines.append("_A report is evidence of coverage, not proof that the change is safe._")
    return "\n".join(lines)


def manifest_sha256(manifest: dict[str, Any]) -> str:
    import json

    return sha256_text(json.dumps(manifest, sort_keys=True))


# -- HTML -------------------------------------------------------------------
SEVERITY_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}


def render_html(report: dict[str, Any]) -> str:
    """A self-contained HTML rendering for a reader who does not read Markdown."""
    from html import escape

    def esc(value) -> str:
        # Every interpolated field is escaped, including numbers: the report
        # may be re-rendered from third-party JSON by `sr report --from`.
        return escape(str(value))

    run = report["run"]
    verdict = report["verdict"]
    summary = report["summary"]
    coverage = report["coverage"]
    findings = sorted(report["findings"], key=lambda item: item["priority"]["rank"])
    repo_name = run["repo"]["root"].rstrip("/").split("/")[-1] or "repository"
    rows = "".join(
        f"<tr><td>{esc(severity.title())}</td>"
        f"<td class='num'>{esc(summary['by_severity'][severity])}</td>"
        f"<td>{esc('Fails the pipeline' if severity in ('critical', 'high') else 'Reported')}</td></tr>"
        for severity in SEVERITY_LABELS
    )
    findings_html = "".join(_html_finding(finding, escape) for finding in findings) or (
        "<p class='muted'>No findings were reproduced in the coverage below.</p>"
    )
    coverage_rows = "".join(
        f"<tr><td>{esc(language['language'])}</td><td>{esc(language['tier'])}</td>"
        f"<td class='num'>{esc(language['files'])}</td><td class='num'>{esc(language['loc'])}</td>"
        f"<td>{esc(', '.join(language['tools']) or '—')}</td></tr>"
        for language in run["detected_languages"]
    )
    skipped = ", ".join(
        f"{item['analyzer']} ({item['reason']})" for item in coverage["analyzers_skipped"]
    ) or "none"
    limitations = "".join(f"<li>{escape(item)}</li>" for item in verdict["limitations"])
    errors = "".join(
        f"<li><code>{escape(item['code'])}</code> · {escape(item['message'])}</li>"
        for item in report["errors"]
    ) or "<li>none</li>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Review — {escape(repo_name)}</title>
<style>
:root {{ color-scheme: light dark; --bg:#fff; --fg:#16181d; --muted:#5c6470; --line:#d9dde3; --panel:#f6f8fa; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#14161a; --fg:#e8eaee; --muted:#9aa3af; --line:#2a2f37; --panel:#1b1f24; }} }}
* {{ box-sizing: border-box; }}
body {{ margin:0 auto; max-width:1020px; padding:2rem 1.25rem 4rem; background:var(--bg); color:var(--fg);
       font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
h1 {{ font-size:1.6rem; margin:0 0 .5rem; }}
h2 {{ font-size:1.15rem; margin:2.2rem 0 .75rem; border-bottom:1px solid var(--line); padding-bottom:.35rem; }}
h3 {{ font-size:1rem; margin:1.5rem 0 .4rem; }}
a {{ color:inherit; }}
code,pre {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:.86em; }}
pre {{ background:var(--panel); border:1px solid var(--line); border-radius:6px; padding:.75rem; overflow:auto; }}
.meta {{ color:var(--muted); font-size:.9rem; }}
.notice {{ background:var(--panel); border-left:3px solid #b08900; padding:.75rem 1rem; margin:1rem 0; font-size:.92rem; }}
table {{ width:100%; border-collapse:collapse; margin:.5rem 0 1rem; font-size:.92rem; }}
th,td {{ text-align:left; border-bottom:1px solid var(--line); padding:.45rem .5rem; vertical-align:top; }}
th {{ color:var(--muted); font-weight:600; }}
td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.badge {{ display:inline-block; border-radius:999px; padding:.1rem .55rem; font-size:.75rem; font-weight:600; }}
.sev-critical {{ background:#7f1d1d; color:#fff; }}
.sev-high {{ background:#b45309; color:#fff; }}
.sev-medium {{ background:#a16207; color:#fff; }}
.sev-low {{ background:#1d4ed8; color:#fff; }}
.sev-info {{ background:#4b5563; color:#fff; }}
.finding {{ border:1px solid var(--line); border-radius:8px; padding:1rem 1.1rem; margin:1rem 0; }}
.finding h3 {{ margin-top:0; }}
.muted {{ color:var(--muted); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:.75rem; margin:1rem 0; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:.75rem 1rem; }}
.card .big {{ font-size:1.5rem; font-variant-numeric:tabular-nums; }}
footer {{ margin-top:3rem; color:var(--muted); font-size:.85rem; border-top:1px solid var(--line); padding-top:1rem; }}
</style>
</head>
<body>
<h1>Security Review — {escape(repo_name)}</h1>
<p class="meta">Commit <code>{esc(str(run['repo']['commit_sha'] or 'uncommitted'))}</code> ·
Reviewed {esc(run['finished_at'])} · Mode {esc(run['mode'])} ·
{esc(coverage['files_analyzed'])} of {esc(coverage['files_total'])} files · {esc(coverage['loc_analyzed'])} lines ·
{esc(len(run['detected_languages']))} languages</p>
<p>{esc(verdict['headline'])}</p>
<p><strong>Top risk:</strong> {esc(verdict['top_risk'])}<br>
<strong>Do this first:</strong> {esc(verdict['next_action'])}</p>
<div class="notice">This report covers what is listed under Coverage. Absence of findings is evidence
of coverage, not proof that the codebase is free of weaknesses.</div>
<div class="grid">
<div class="card"><div class="muted">Findings</div><div class="big">{esc(summary['total'])}</div></div>
<div class="card"><div class="muted">Critical</div><div class="big">{esc(summary['by_severity']['critical'])}</div></div>
<div class="card"><div class="muted">High</div><div class="big">{esc(summary['by_severity']['high'])}</div></div>
<div class="card"><div class="muted">Needs validator</div><div class="big">{esc(summary['needs_validator_count'])}</div></div>
</div>
<h2>Findings at a glance</h2>
<table><thead><tr><th>Severity</th><th>Count</th><th>Gate</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Findings</h2>
{findings_html}
<h2>Coverage</h2>
<table><thead><tr><th>Language</th><th>Tier</th><th>Files</th><th>Lines</th><th>Analyzers</th></tr></thead>
<tbody>{coverage_rows}</tbody></table>
<p class="meta">Analyzers not applied: {esc(skipped)}</p>
<p class="meta">Files excluded: {esc(len(coverage['excluded']))}</p>
<h2>Limitations</h2>
<ul>{limitations}</ul>
<h2>Run notes</h2>
<ul>{errors}</ul>
<footer>
Rule pack <code>{esc(run['rule_pack_digest'][:16])}…</code> ·
Config <code>{esc(run['config_hash'][:16])}…</code> ·
Manifest <code>{esc(report['attestation']['manifest_sha256'][:16])}…</code> ·
Generated by security-review {esc(__version__)}.
A report is evidence of coverage, not proof that the codebase is safe.
</footer>
</body>
</html>
"""


def _html_finding(finding: dict, escape) -> str:
    def esc(value) -> str:
        return escape(str(value))

    cvss = finding["cvss"]
    steps = "".join(
        f"{esc(step['label'])}: {esc(step['file'])}:{esc(step['line'])}  {esc(step['code'])}\n"
        for step in finding["data_flow_path"]
    )
    return f"""<article class="finding">
<h3><span class="badge {esc(SEVERITY_CLASS.get(finding['severity'], 'sev-info'))}">{esc(finding['severity'].upper())}</span>
{esc(finding['finding_id'])} · {esc(finding['title'])}</h3>
<p class="meta"><code>{esc(finding['location']['file'])}:{esc(finding['location']['line_start'])}</code>
· confidence {esc(finding['confidence'])} · evidence {esc(finding['evidence']['tier'])}
· priority {esc(finding['priority']['score'])} ({esc(finding['priority']['queue'])})</p>
<p class="meta">{esc(', '.join(finding['cwe']))} ·
{esc(', '.join(finding['owasp']))} ({esc(finding['owasp_edition'])}) ·
CVSS v4.0 {esc(cvss['vector'])} ({esc(cvss['score'])}) ·
CVSS v3.1 {esc(cvss['v3_1']['vector'])} ({esc(cvss['v3_1']['score'])})</p>
<p><strong>What an attacker can do</strong><br>{esc(finding['impact'])}</p>
<p><strong>Reachability</strong><br>{esc(finding['exploitability']['reachable'])}
({esc(', '.join(finding['exploitability']['reachable_from']) or 'no confirmed entry point')})</p>
<pre>{steps or 'no recorded data flow'}</pre>
<pre>{esc(finding['location']['snippet'])}</pre>
<p><strong>Fix</strong><br>{esc(finding['remediation']['summary'])}</p>
</article>"""
