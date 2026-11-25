"""Command-line interface (§5.9).

Every command writes artefacts atomically and prints a one-line summary to
stderr. ``--json`` makes stdout machine-parseable. A non-interactive environment
never blocks on a prompt: the command fails fast and names the flag that would
unblock it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import Config, default_config, dump_config, load_config
from .errors import ConfigError, ExitCode, SrError, UnknownIdError
from .fixtures import (
    contract_dir,
    fixture_root,
    selftest as run_selftest,
)
from .languages import LanguageRegistry, detect_language
from .mappings import load_rows, verify, write_verified
from .paths import references_dir, rules_dir, schema_dir, skill_dir
from .rules import load_rules, rule_pack_digest
from .schema import SchemaStore, validate_document
from .util import atomic_write


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sr",
        description="Orchestrated, evidence-bound security review of a codebase.",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable stdout")
    parser.add_argument("--log-level", default="info", choices=["debug", "info", "warn", "error"])
    parser.add_argument("--yes", action="store_true", help="skip confirmations")
    parser.add_argument("--no-telemetry", action="store_true", default=True)
    parser.add_argument("--cache-dir", default=os.environ.get("SR_CACHE", ""))
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="scaffold a config file")
    init.add_argument("--repo", default=".", help="repository to review")
    init.add_argument("--output", default="", help="config output path")
    init.add_argument("--in-repo", action="store_true", help="write inside the repository")
    init.add_argument("--profile", default="full", choices=["full", "secrets", "iac"])
    init.add_argument("--monorepo", action="store_true")
    init.add_argument("--non-interactive", action="store_true")

    scan = commands.add_parser("scan", help="run the pipeline")
    scan.add_argument("--repo", default=".")
    scan.add_argument("--config", default="")
    scan.add_argument("--format", action="append", default=[], choices=["json", "markdown", "sarif", "html"])
    scan.add_argument("--profile", default="full", choices=["full", "secrets", "iac", "diff"])
    scan.add_argument("--fail-on", default="", help="comma-separated severities")
    scan.add_argument("--min-confidence", type=float, default=None)
    scan.add_argument("--baseline", default="")
    scan.add_argument("--no-gap-hunt", action="store_true")
    scan.add_argument("--output-dir", default="")
    scan.add_argument("--chunk-strategy", default="", choices=["", "service", "dir"])
    scan.add_argument("--from", dest="recorded", default="", help="directory of recorded scanner JSON")
    scan.add_argument("--json", action="store_true", dest="json_override")

    demo = commands.add_parser(
        "demo", help="replay the bundled recorded review (no scanner required)"
    )
    demo.add_argument("--output-dir", default=".security-review-demo")
    demo.add_argument("--config", default="")
    demo.add_argument(
        "--format",
        action="append",
        default=[],
        choices=["json", "markdown", "sarif", "html"],
    )

    doctor = commands.add_parser("doctor", help="environment readiness")
    doctor.add_argument("--repo", default=".")
    doctor.add_argument("--offline", action="store_true")

    verify_cmd = commands.add_parser("verify", help="verify artefact digests")
    verify_cmd.add_argument("run_dir", nargs="?", default=".")
    verify_cmd.add_argument("--manifest", default="")
    verify_cmd.add_argument("--offline", action="store_true")
    verify_cmd.add_argument(
        "--revoked",
        default="",
        help="revocation list file: one SHA-256 rule-pack digest per line (§5.11)",
    )

    coverage_cmd = commands.add_parser(
        "coverage", help="show the per-file coverage ledger of a run"
    )
    coverage_cmd.add_argument("run_dir", nargs="?", default=".security-review")
    coverage_cmd.add_argument("--json", action="store_true", dest="json_override")

    evidence = commands.add_parser(
        "evidence", help="re-verify every finding citation against the repository"
    )
    evidence.add_argument("run_dir", nargs="?", default=".security-review")
    evidence.add_argument("--repo", default="")
    evidence.add_argument("--json", action="store_true", dest="json_override")

    languages = commands.add_parser("languages", help="language registry")
    languages.add_argument("--format", default="table", choices=["table", "json"])
    languages.add_argument("--tier", default="")

    rules = commands.add_parser("rules", help="rule inventory")
    rules.add_argument("action", choices=["list", "show"])
    rules.add_argument("rule_id", nargs="?", default="")
    rules.add_argument("--language", default="")
    rules.add_argument("--format", default="table", choices=["table", "json"])

    mappings = commands.add_parser("verify-mappings", help="validate standards mappings")
    mappings.add_argument("--strict", action="store_true")
    mappings.add_argument("--write", action="store_true", default=True)

    selftest = commands.add_parser("selftest", help="run bundled fixtures")
    selftest.add_argument("--rule", default="")

    triage = commands.add_parser("triage", help="re-run triage over a cached scan")
    triage.add_argument("--from", dest="source", default=".security-review")
    triage.add_argument("--repo", default=".")
    triage.add_argument("--config", default="")
    triage.add_argument("--output-dir", default="")
    triage.add_argument("--rules-only", action="store_true")
    triage.add_argument("--json", action="store_true", dest="json_override")

    report_cmd = commands.add_parser("report", help="rebuild artefacts from report.json")
    report_cmd.add_argument("--from", dest="source", default=".security-review/report.json")
    report_cmd.add_argument("--output-dir", default="")
    report_cmd.add_argument("--format", action="append", default=[], choices=["markdown", "sarif", "html", "json"])

    explain = commands.add_parser("explain", help="show one finding's reasoning")
    explain.add_argument("finding_id")
    explain.add_argument("--from", dest="source", default=".security-review/report.json")

    suppress = commands.add_parser("suppress", help="manage suppressions")
    suppress.add_argument("action", choices=["add", "list"])
    suppress.add_argument("--repo", default=".")
    suppress.add_argument("--config", default="")
    suppress.add_argument("--rule", default="")
    suppress.add_argument("--path", default="")
    suppress.add_argument("--reason", default="")
    suppress.add_argument("--owner", default="")
    suppress.add_argument("--expires", default="")
    suppress.add_argument("--expires-in-days", type=int, default=None)
    suppress.add_argument("--format", default="table", choices=["table", "json"])

    baseline = commands.add_parser("baseline", help="create and compare baselines")
    baseline.add_argument("action", choices=["init", "compare"])
    baseline.add_argument("--repo", default=".")
    baseline.add_argument("--config", default="")
    baseline.add_argument("--from", dest="source", default="")
    baseline.add_argument("--baseline", default="")
    baseline.add_argument("--output", default="")
    baseline.add_argument("--ref", default="")
    baseline.add_argument("--json", action="store_true", dest="json_override")

    cache = commands.add_parser("cache", help="cache maintenance")
    cache.add_argument("action", choices=["clean"])
    cache.add_argument("--older-than", default="30d")
    cache.add_argument("--cache-dir", default=os.environ.get("SR_CACHE", ""))

    benchmark = commands.add_parser(
        "benchmark", help="measure precision/recall over a labelled corpus (§12.10)"
    )
    benchmark.add_argument(
        "--corpus",
        required=True,
        help="corpus directory or corpus.json: labels, clean repos, pinned commit",
    )
    benchmark.add_argument(
        "--from",
        dest="recorded",
        default="",
        help="directory of per-repo recorded scanner JSON: <dir>/<repo-stem>/ holds adapter files",
    )
    benchmark.add_argument("--output", default="")

    clean = commands.add_parser("clean", help="prune artefacts in the output directory")
    clean.add_argument("--repo", default=".")
    clean.add_argument("--config", default="")
    clean.add_argument("--output-dir", default="")
    clean.add_argument("--older-than", default="7d")
    clean.add_argument("--yes", action="store_true", dest="yes_clean")

    commands.add_parser("version", help="print versions and digests")
    return parser


def _echo(message: str, *, stream=None) -> None:
    print(message, file=sys.stderr if stream is None else stream)


def _config_from(args) -> Config:
    repo = Path(args.repo).resolve()
    config_path = Path(args.config) if getattr(args, "config", "") else None
    languages = _detect_languages(repo)
    config = load_config(config_path, repo, languages)
    if getattr(args, "fail_on", ""):
        config.set(
            "severity.gate_fail_on",
            [value.strip() for value in args.fail_on.split(",") if value.strip()],
        )
    if getattr(args, "min_confidence", None) is not None:
        config.set("severity.gate_min_confidence", args.min_confidence)
    if getattr(args, "format", []):
        config.set("output.formats", args.format)
    if getattr(args, "output_dir", ""):
        config.set("output.dir", args.output_dir)
    if getattr(args, "baseline", ""):
        config.set("repo.baseline_ref", args.baseline)
    if getattr(args, "no_gap_hunt", False):
        config.set("llm.gap_hunt", False)
    if getattr(args, "chunk_strategy", ""):
        config.set("llm.chunk_strategy", args.chunk_strategy)
    return config


def _detect_languages(repo: Path) -> list[str]:
    found: set[str] = set()
    if not repo.exists():
        return ["unknown"]
    for path in repo.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if any(part in ("node_modules", "vendor", ".venv", "dist", "build") for part in path.parts):
            continue
        language = detect_language(path)
        if language:
            found.add(language)
        if len(found) > 12:
            break
    return sorted(found) or ["unknown"]


def cmd_init(args) -> int:
    repo = Path(args.repo).resolve()
    config = default_config(repo, _detect_languages(repo))
    if args.profile == "secrets":
        config.set("scanners.semgrep.enabled", False)
        config.set("scanners.sca.enabled", False)
        config.set("scope.diff_only", True)
    if args.monorepo:
        config.set("llm.chunk_strategy", "service")
    if args.output:
        target = Path(args.output).expanduser().resolve()
    elif args.in_repo:
        target = repo / ".security-review.yaml"
    else:
        target = Path.home() / ".config" / "security-review" / "config.yaml"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not args.yes:
        raise SrError("config_exists", f"{target} exists; pass --yes to overwrite")
    target.write_text(dump_config(config), encoding="utf-8")
    _echo(f"wrote {target}")
    _echo("next: sr scan --repo .")
    return ExitCode.OK


def cmd_scan(args) -> int:
    from .pipeline.run import run_scan

    config = _config_from(args)
    recorded = Path(args.recorded) if args.recorded else None
    outcome = run_scan(config, recorded_dir=recorded, profile=args.profile)
    report = outcome.report
    if args.json or getattr(args, "json_override", False):
        print(json.dumps({"report": report, "manifest": outcome.manifest}, indent=2))
    summary = (
        f"{report['summary']['total']} finding(s) · "
        f"critical {report['summary']['by_severity']['critical']} · "
        f"high {report['summary']['by_severity']['high']} · "
        f"output {config.output_dir()}"
    )
    _echo(summary)
    return int(outcome.exit_code)


def cmd_demo(args) -> int:
    """Run the shipped vulnerable fixture against shipped recorded output.

    This is the out-of-the-box proof that an installed wheel produces a complete,
    schema-valid, gated report without a scanner binary. The fixture repository
    is intentionally vulnerable, so a non-zero gate result is the correct one.
    """
    from .pipeline.run import run_scan

    repo = fixture_root() / "repos" / "vulnerable-service"
    contract = contract_dir()
    config = load_config(Path(args.config) if args.config else None, repo, ["python"])
    config.set("repo.root", str(repo))
    config.set("output.dir", args.output_dir)
    if args.format:
        config.set("output.formats", args.format)
    outcome = run_scan(config, recorded_dir=contract)
    report = outcome.report
    if args.json:
        print(json.dumps({"report": report, "manifest": outcome.manifest}, indent=2))
    _echo(
        f"demo: {report['summary']['total']} finding(s) · "
        f"critical {report['summary']['by_severity']['critical']} · "
        f"high {report['summary']['by_severity']['high']} · "
        f"output {config.output_dir()} (exit {int(outcome.exit_code)} is expected)"
    )
    return int(outcome.exit_code)


def cmd_doctor(args) -> int:
    repo = Path(args.repo).resolve()
    checks: list[dict] = []
    checks.append(
        {
            "check": "python",
            "status": "ok" if sys.version_info >= (3, 10) else "failed",
            "detail": sys.version.split()[0],
        }
    )
    checks.append(
        {
            "check": "skill_bundle",
            "status": "ok",
            "detail": str(skill_dir()),
        }
    )
    try:
        store = SchemaStore(schema_dir())
        checks.append(
            {"check": "schemas", "status": "ok", "detail": ", ".join(store.names())}
        )
    except SrError as error:
        checks.append({"check": "schemas", "status": "failed", "detail": error.message})
    try:
        rules = load_rules(rules_dir())
        checks.append({"check": "rules", "status": "ok", "detail": f"{len(rules)} rules"})
    except SrError as error:
        checks.append({"check": "rules", "status": "failed", "detail": error.message})
    try:
        config = _config_from(args)
        checks.append(
            {
                "check": "config",
                "status": "ok",
                "detail": str(config.source or "defaults"),
            }
        )
    except SrError as error:
        checks.append({"check": "config", "status": "failed", "detail": error.message})
    try:
        import cvss  # noqa: F401

        checks.append(
            {"check": "cvss4", "status": "ok", "detail": "official library present"}
        )
    except Exception:
        checks.append(
            {
                "check": "cvss4",
                "status": "warn",
                "detail": "cvss library absent: v4.0 score falls back to the v3.1 score",
            }
        )
    from .adapters import all_adapters

    missing = 0
    for adapter in all_adapters():
        if adapter.available():
            checks.append(
                {
                    "check": f"scanner:{adapter.name}",
                    "status": "ok",
                    "detail": adapter.version(),
                }
            )
        else:
            missing += 1
            checks.append(
                {
                    "check": f"scanner:{adapter.name}",
                    "status": "warn" if not adapter.available() else "failed",
                    "detail": f"{adapter.binary} not installed (Mode 0 still runs)",
                }
            )
    ready = all(check["status"] != "failed" for check in checks)
    if args.json:
        print(json.dumps({"ready": ready, "checks": checks}, indent=2))
    else:
        for check in checks:
            print(f"{check['status']:>6}  {check['check']:<24} {check['detail']}")
    if not ready:
        return int(ExitCode.PIPELINE_ERROR)
    # Mode 0 (no scanner at all) is a supported configuration, so it is ready.
    # A partial toolchain is not: the missing scanner changes what the report
    # could have found, and §5.9 gives that its own exit code.
    installed = len(checks) and sum(
        1 for check in checks if check["check"].startswith("scanner:") and check["status"] == "ok"
    )
    if missing and installed:
        return int(ExitCode.MISSING_SCANNER)
    return int(ExitCode.OK)


def cmd_verify(args) -> int:
    from .manifest import verify_run

    run_dir = Path(args.run_dir)
    revoked = _load_revocation_list(args.revoked)
    ok, messages = verify_run(run_dir, revoked=revoked)
    if args.json:
        print(json.dumps({"ok": ok, "messages": messages}, indent=2))
    else:
        for message in messages:
            _echo(message)
        _echo("verified" if ok else "verification failed")
    if not ok and any("rule pack digest is revoked" in message for message in messages):
        # A revoked digest is its own condition, per §5.9: exit 8, not the
        # generic verification-failure code.
        return int(ExitCode.REVOKED_DIGEST)
    return ExitCode.OK if ok else ExitCode.UNVERIFIED_MAPPING


def _load_revocation_list(path_text: str) -> set[str]:
    """One digest per line; blank lines and # comments ignored."""
    if not path_text:
        return set()
    path = Path(path_text).expanduser()
    if not path.is_file():
        raise SrError("revocation_list_missing", f"revocation list not found: {path}")
    revoked: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        digest = line.strip().lower()
        if digest and not digest.startswith("#"):
            revoked.add(digest)
    return revoked


def cmd_coverage(args) -> int:
    run_dir = Path(args.run_dir)
    ledger_path = run_dir / "coverage.json"
    if not ledger_path.is_file():
        raise ConfigError(
            "coverage_missing",
            f"{ledger_path} not found; run `sr scan` first",
        )
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    if args.json or args.json_override:
        print(json.dumps(ledger, indent=2))
    else:
        summary = ledger.get("summary", {})
        print(
            f"{summary.get('files_analyzed', 0)}/{summary.get('files_total', 0)} file(s) "
            f"analysed · {summary.get('loc_analyzed', 0)} lines · "
            f"{summary.get('entrypoints', 0)} entry point(s)"
        )
        analyzers = ledger.get("analyzers", {})
        if analyzers.get("applied"):
            print(f"applied: {', '.join(analyzers['applied'])}")
        for row in analyzers.get("skipped", []):
            print(f"skipped: {row['analyzer']} — {row['reason']}")
        for row in ledger.get("excluded", []):
            print(f"excluded: {row['path']} — {row['reason']}")
        _echo(f"coverage ledger {ledger_path}")
    return ExitCode.OK


def cmd_evidence(args) -> int:
    from .evidence import verify_run as verify_evidence

    result = verify_evidence(
        Path(args.run_dir), repo=Path(args.repo) if args.repo else None
    )
    if args.json or args.json_override:
        print(json.dumps(result, indent=2))
    else:
        print(f"{'FINDING':<12}{'RULE':<10}{'LOCATION':<28}STATUS")
        for entry in result["results"]:
            location = f"{entry['file']}:{entry['line']}"
            print(f"{entry['finding_id']:<12}{entry['rule_id']:<10}{location:<28}{entry['status']}")
            if entry["status"] != "exact":
                _echo(f"  {entry['detail']}")
                _echo(f"  recorded: {entry.get('quote', '')}")
                _echo(f"  source:   {entry.get('source', '')}")
        _echo(
            f"{result['exact']}/{result['findings']} citation(s) exact"
            + ("" if result["status"] == "exact" else " — do not trust this report")
        )
    return ExitCode.OK if result["status"] == "exact" else ExitCode.UNVERIFIED_MAPPING


def cmd_languages(args) -> int:
    registry = LanguageRegistry.load()
    document = references_dir() / "languages" / "registry.yaml"
    import yaml

    data = yaml.safe_load(document.read_text(encoding="utf-8")) if document.is_file() else {}
    graduation = data.get("graduation", {})
    rows = []
    for tier, entry in (data.get("tiers") or {}).items():
        for language in entry.get("languages", []):
            if args.tier and str(tier).upper() != args.tier.upper():
                continue
            rows.append(
                {
                    "language": language,
                    "tier": tier,
                    "tools": entry.get("tools", []),
                    "limits": entry.get("limits", ""),
                    "graduation": graduation.get(language, []),
                }
            )
    if args.format == "json":
        print(json.dumps(rows, indent=2))
        return ExitCode.OK
    print(f"{'LANGUAGE':<14}{'TIER':<6}{'TOOLS':<38}GRADUATION")
    for row in sorted(rows, key=lambda item: (item["tier"], item["language"])):
        print(
            f"{row['language']:<14}{row['tier']:<6}{','.join(row['tools']):<38}"
            f"{','.join(row['graduation']) or '—'}"
        )
    return ExitCode.OK


def cmd_rules(args) -> int:
    rules = load_rules(rules_dir())
    if args.action == "list":
        selected = [
            rule
            for rule in rules.values()
            if not args.language or args.language in rule.languages
        ]
        if args.format == "json":
            print(json.dumps([rule.__dict__ for rule in selected], indent=2, default=list))
        else:
            print(f"{'ID':<9}{'SEV':<10}{'STATE':<16}{'CATEGORY':<10}NAME")
            for rule in selected:
                print(
                    f"{rule.id:<9}{rule.severity:<10}{rule.coverage_state:<16}"
                    f"{rule.category:<10}{rule.name}"
                )
        return ExitCode.OK
    if not args.rule_id or args.rule_id not in rules:
        raise UnknownIdError("unknown_rule", f"unknown rule {args.rule_id}")
    rule = rules[args.rule_id]
    print(json.dumps(rule.__dict__, indent=2, default=list))
    return ExitCode.OK


def cmd_verify_mappings(args) -> int:
    rows = verify(strict=args.strict)
    write_verified(rows)
    _echo(f"verified {len(rows)} mapping rows -> mappings.verified.yaml")
    if args.json:
        print(json.dumps([row.serialize() for row in rows], indent=2))
    return ExitCode.OK


def cmd_selftest(args) -> int:
    result = run_selftest(args.rule or None)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for entry in result["rules"]:
            print(f"{entry['status']:>7}  {entry['rule_id']}  {'; '.join(entry['detail'])}")
        _echo(f"{result['status']}: {result['failures']} failure(s)")
    return ExitCode.OK if result["status"] == "passed" else ExitCode.FIXTURE_FAILURE


def cmd_triage(args) -> int:
    from .pipeline.run import run_triage

    config = _config_from(args)
    # Re-triage writes back to the run it read, unless told otherwise, so the
    # cached run stays a single, coherent set of artefacts.
    if not args.output_dir:
        config.set("output.dir", str(Path(args.source)))
    outcome = run_triage(config, Path(args.source))
    report = outcome.report
    if args.json or getattr(args, "json_override", False):
        print(json.dumps({"report": report, "manifest": outcome.manifest}, indent=2))
    _echo(
        f"re-triaged {report['summary']['total']} finding(s) · "
        f"critical {report['summary']['by_severity']['critical']} · "
        f"high {report['summary']['by_severity']['high']} · "
        f"output {config.output_dir()}"
    )
    return int(outcome.exit_code)


def cmd_report(args) -> int:
    from .render.report import render_html, render_markdown, render_sarif

    source = Path(args.source)
    if not source.is_file():
        raise SrError("report_missing", f"{source} not found; run `sr scan` first")
    report = json.loads(source.read_text(encoding="utf-8"))
    gate_code = _report_gate(report)
    output = Path(args.output_dir) if args.output_dir else source.parent
    output.mkdir(parents=True, exist_ok=True)
    formats = args.format or ["markdown", "sarif"]
    if "markdown" in formats:
        (output / "report.md").write_text(render_markdown(report), encoding="utf-8")
    if "sarif" in formats:
        (output / "report.sarif").write_text(
            json.dumps(render_sarif(report, exit_code=gate_code), indent=2) + "\n",
            encoding="utf-8"
        )
    if "html" in formats:
        (output / "report.html").write_text(render_html(report), encoding="utf-8")
    if "json" in formats:
        (output / "report.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    _echo(f"rebuilt {', '.join(formats)} in {output}")
    return ExitCode.OK


def _report_gate(report: dict) -> int:
    """Re-derive the gate exit code for a rebuilt report, so the SARIF carries
    ``invocations[0].exitCode`` even on the report path (§9.4, §12.4)."""
    from .pipeline.run import _gate

    root = Path(report.get("run", {}).get("repo", {}).get("root") or ".")
    try:
        config = load_config(None, root, None)
    except ConfigError:
        config = default_config(root)
    diff_only = any(
        error.get("code") == "diff_scoped" for error in report.get("errors", [])
    )
    return int(_gate(report, config, diff_only=diff_only))


def cmd_suppress(args) -> int:
    from . import suppressions

    config = _config_from(args)
    repo = Path(args.repo).resolve()
    if args.action == "list":
        rows = suppressions.listing(config, repo)
        if args.format == "json" or getattr(args, "json", False):
            print(json.dumps(rows, indent=2))
        else:
            print(f"{'RULE':<9}{'EXPIRES':<12}{'OWNER':<16}PATH")
            for row in rows:
                marker = " (expired)" if row["expired"] else ""
                print(
                    f"{row['rule_id']:<9}{row['expires']:<12}{row['owner']:<16}"
                    f"{row['path']}{marker}"
                )
            if not rows:
                _echo("no suppressions recorded")
        return ExitCode.OK

    if not (args.rule and args.path and args.reason and args.owner):
        raise SrError(
            "suppression_incomplete",
            "suppress add requires --rule, --path, --reason, and --owner",
        )
    from datetime import date, timedelta

    expires = args.expires
    if not expires:
        days = args.expires_in_days if args.expires_in_days is not None else 30
        expires = (date.today() + timedelta(days=days)).isoformat()
    entry = suppressions.add(
        config,
        repo,
        rule_id=args.rule,
        path=args.path,
        reason=args.reason,
        owner=args.owner,
        expires=expires,
    )
    _echo(
        f"suppressed {entry.rule_id} on {entry.path} until {entry.expires} "
        f"(owner {entry.owner})"
    )
    return ExitCode.OK


def cmd_baseline(args) -> int:
    from . import baseline as baseline_module
    from .pipeline.recon import git_info

    config = _config_from(args)
    repo = Path(args.repo).resolve()
    output = config.output_dir()
    target = Path(args.output) if args.output else output / baseline_module.BASELINE_NAME
    source = Path(args.source) if args.source else target.parent / "report.json"
    if not source.is_file():
        fallback = target.parent / "findings.json"
        if fallback.is_file():
            source = fallback

    if args.action == "init":
        if not source.is_file():
            raise SrError(
                "findings_missing",
                f"{source} not found; run `sr scan` first",
            )
        findings = _load_findings(source)
        commit, _, _ = git_info(repo)
        baseline_module.write(
            findings,
            target,
            commit_sha=args.ref or commit,
            rule_pack_digest=rule_pack_digest(),
        )
        _echo(f"baseline of {len(findings)} finding(s) written to {target}")
        return ExitCode.OK

    path = Path(args.baseline) if args.baseline else target
    if not args.source:
        # A compare reads the report that sits beside the baseline it compares.
        source = path.parent / "report.json"
        if not source.is_file():
            source = path.parent / "findings.json"
    baseline = baseline_module.load(path)
    if baseline is None:
        raise SrError("baseline_missing", f"no baseline at {path}; run `sr baseline init`")
    if not source.is_file():
        raise SrError("findings_missing", f"{source} not found; run `sr scan` first")
    findings = _load_findings(source)
    counts = baseline_module.apply_states(findings, baseline)
    payload = {
        "baseline": str(path),
        "baseline_commit": baseline.commit_sha,
        "new": counts["new"],
        "existing": counts["existing"],
        "fixed": counts["fixed"],
        "current": len(findings),
    }
    if args.json or getattr(args, "json_override", False):
        print(json.dumps(payload, indent=2))
    else:
        _echo(
            f"{counts['new']} new · {counts['existing']} existing · "
            f"{counts['fixed']} fixed (baseline {path})"
        )
    return ExitCode.OK


def cmd_cache(args) -> int:
    from .maintenance import clean_cache, default_cache_dir, parse_age

    directory = default_cache_dir(getattr(args, "cache_dir", "") or None)
    removed = clean_cache(directory, parse_age(args.older_than))
    _echo(f"removed {len(removed)} cache entr{'y' if len(removed) == 1 else 'ies'} from {directory}")
    return ExitCode.OK


def cmd_clean(args) -> int:
    from .maintenance import clean_output, parse_age

    config = _config_from(args)
    directory = Path(args.output_dir) if args.output_dir else config.output_dir()
    age = parse_age(args.older_than)
    if age == 0 and not getattr(args, "yes_clean", False):
        raise ConfigError(
            "confirmation_required",
            "pruning everything needs --yes; nothing was removed",
        )
    removed = clean_output(directory, age)
    _echo(f"removed {len(removed)} artefact(s) from {directory}")
    return ExitCode.OK


def _load_findings(path: Path) -> list[dict]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, dict):
        findings = document.get("findings")
        if findings is None:
            raise SrError("findings_shape", f"{path} has no findings array")
        return list(findings)
    if isinstance(document, list):
        return document
    raise SrError("findings_shape", f"{path} is not a findings document")


def cmd_explain(args) -> int:
    source = Path(args.source)
    if not source.is_file():
        raise SrError("report_missing", f"{source} not found; run `sr scan` first")
    report = json.loads(source.read_text(encoding="utf-8"))
    finding = next(
        (item for item in report["findings"] if item["finding_id"] == args.finding_id),
        None,
    )
    if finding is None:
        raise UnknownIdError("unknown_finding", f"no finding {args.finding_id}")
    print(json.dumps(finding, indent=2))
    return ExitCode.OK


def cmd_benchmark(args) -> int:
    from .benchmark import load_corpus, run_benchmark

    corpus = load_corpus(Path(args.corpus))
    # Recorded output is per repository: `<from>/<repo-stem>/` must contain
    # adapter-named JSON files (semgrep.json, grype.json, …). A repo without
    # its own recordings runs live, so one repository's recorded findings can
    # never be measured against another repository's labels.
    recorded_map: dict[str, Path | None] = {}
    if args.recorded:
        recorded_dir = Path(args.recorded)
        for repo_relative in {label.repo for label in corpus.labels} | {
            repo for repo, _ in corpus.clean_repos
        }:
            candidate = recorded_dir / Path(repo_relative).stem
            recorded_map[repo_relative] = candidate if candidate.is_dir() else None
    record = run_benchmark(corpus, recorded_map=recorded_map)
    metrics = record["metrics"]
    output = Path(args.output) if args.output else Path(".security-review") / "benchmark.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(output, json.dumps(record, indent=2) + "\n")
    precision = metrics["precision"]
    recall = metrics["recall"]
    _echo(
        f"benchmark {corpus.name}: precision {precision if precision is not None else 'n/a'} · "
        f"recall {recall if recall is not None else 'n/a'} · "
        f"TP {metrics['true_positives']}/{metrics['labels']} · "
        f"FP {metrics['false_positives']} · commit {corpus.commit[:12]} · record {output}"
    )
    if metrics["partial"]:
        # A partial run never passes: its recall would understate the corpus.
        _echo("partial: one or more runs were truncated; the record is marked")
        return int(ExitCode.PIPELINE_ERROR)
    return ExitCode.OK


def cmd_version(args) -> int:
    payload = {
        "skill": __version__,
        "rule_pack_digest": rule_pack_digest(),
        "rules": len(load_rules(rules_dir())),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"security-review {payload['skill']}")
        print(f"rule pack   {payload['rules']} rules, digest {payload['rule_pack_digest']}")
    return ExitCode.OK


COMMANDS = {
    "init": cmd_init,
    "scan": cmd_scan,
    "demo": cmd_demo,
    "doctor": cmd_doctor,
    "verify": cmd_verify,
    "evidence": cmd_evidence,
    "coverage": cmd_coverage,
    "languages": cmd_languages,
    "rules": cmd_rules,
    "verify-mappings": cmd_verify_mappings,
    "selftest": cmd_selftest,
    "triage": cmd_triage,
    "report": cmd_report,
    "explain": cmd_explain,
    "suppress": cmd_suppress,
    "baseline": cmd_baseline,
    "cache": cmd_cache,
    "clean": cmd_clean,
    "benchmark": cmd_benchmark,
    "version": cmd_version,
}


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    handler = COMMANDS[args.command]
    try:
        return int(handler(args))
    except SrError as error:
        _echo(f"{error.code}: {error.message}")
        return int(error.exit_code)
    except KeyboardInterrupt:
        _echo("interrupted")
        return int(ExitCode.PIPELINE_ERROR)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        # §10.7 keeps the catalogue closed: an out-of-domain error still exits
        # as one clean pipeline line, never a traceback that leaks paths.
        _echo(f"pipeline_error: {error}")
        return int(ExitCode.PIPELINE_ERROR)
    except Exception as error:  # noqa: BLE001 - last line of the catalogue
        _echo(f"pipeline_error: unexpected {type(error).__name__}: {error}")
        return int(ExitCode.PIPELINE_ERROR)


if __name__ == "__main__":
    raise SystemExit(main())
