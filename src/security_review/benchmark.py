"""Benchmark harness and the §10.4 baseline record (§12.10, §15).

A benchmark run measures delivered findings against labelled ground truth and
produces a baseline record: precision and recall, per severity band and per
language, with the corpus commit, the rule-pack digest, the scanner-lock
digest, and the prompt-template versions attached. A record that cannot name
its corpus commit is discarded — the harness refuses to emit one (§12.10).

The shipped fixture corpus (``tests/corpora/fixture-corpus.json``) is the
third source of §12.10, not a public corpus: its numbers measure the rule
fixtures end to end and never substitute for a CVEfixes or SecBench run.

Denominators follow §15.2: precision divides by the delivered set, recall by
the labelled set, never by a model's own count.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .config import load_config
from .errors import SrError
from .manifest import prompt_versions
from .paths import rules_dir
from .rules import rule_pack_digest
from .util import sha256_text, utc_now

RECORD_SCHEMA_VERSION = "1"
#: A label may sit a couple of lines off the reported sink without being wrong.
LINE_TOLERANCE = 2
SEVERITY_BANDS = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class CorpusLabel:
    repo: str
    category: str
    file: str
    line: int
    severity: str | None
    note: str


@dataclass(frozen=True)
class Corpus:
    name: str
    root: Path
    role: str
    labels: list[CorpusLabel] = field(default_factory=list)
    clean_repos: list[tuple[str, str]] = field(default_factory=list)  # (repo, note)
    commit: str | None = None


def load_corpus(path: Path) -> Corpus:
    """Load a corpus definition and resolve its commit."""
    path = Path(path).resolve()
    if path.is_dir():
        path = path / "corpus.json"
    if not path.is_file():
        raise SrError("corpus_missing", f"no corpus definition at {path}")
    document = json.loads(path.read_text(encoding="utf-8"))
    root = path.parent
    labels = [
        CorpusLabel(
            repo=str(entry["repo"]),
            category=str(entry.get("category") or entry.get("rule_id") or ""),
            file=str(entry["file"]),
            line=int(entry.get("line", 1)),
            severity=str(entry["severity"]) if entry.get("severity") else None,
            note=str(entry.get("note", "")),
        )
        for entry in document.get("labels", [])
    ]
    clean_repos = [
        (str(entry["repo"]), str(entry.get("note", "")))
        for entry in document.get("clean_repos", [])
    ]
    return Corpus(
        name=str(document.get("name") or path.stem),
        root=root,
        role=str(document.get("role", "")),
        labels=labels,
        clean_repos=clean_repos,
        commit=_corpus_commit(root),
    )


def _corpus_commit(root: Path) -> str | None:
    """The commit the corpus is pinned to, per §12.10's discard rule."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.strip() or None


def _git_top_level(root: Path) -> Path:
    """Repo paths resolve against this corpus's git top level (§12.10)."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return root
    if completed.returncode != 0:
        return root
    return Path(completed.stdout.strip())


def _matches(label: CorpusLabel, finding: dict[str, Any]) -> bool:
    if finding["category"] != label.category:
        return False
    if finding["location"]["file"].replace("\\", "/") != label.file.replace("\\", "/"):
        return False
    span = range(
        finding["location"]["line_start"] - LINE_TOLERANCE,
        finding["location"]["line_end"] + LINE_TOLERANCE + 1,
    )
    return label.line in span


@dataclass
class _Delivered:
    """One delivered finding, kept for the band and language aggregations."""

    severity: str
    language: str
    category: str
    file: str
    line: int
    finding_id: str
    matched_label: int | None


def run_benchmark(
    corpus: Corpus,
    *,
    recorded_map: dict[str, Path | None] | None = None,
    operator: str | None = None,
) -> dict[str, Any]:
    """Run the pipeline over every labelled repo and score the outcome."""
    if corpus.commit is None:
        # §12.10: a benchmark result that cannot name its corpus commit is
        # discarded. Refusing to emit one is the harness's job.
        raise SrError(
            "corpus_commit_missing",
            f"corpus {corpus.root} is not a git work tree; pin it before measuring",
        )
    recorded_map = recorded_map or {}
    top_level = _git_top_level(corpus.root)
    repos = sorted(
        {label.repo for label in corpus.labels} | {repo for repo, _ in corpus.clean_repos}
    )
    delivered: list[_Delivered] = []
    per_repo: list[dict[str, Any]] = []
    partial = False

    for repo_relative in repos:
        repo = (top_level / repo_relative).resolve()
        if not repo.is_dir():
            raise SrError("corpus_repo_missing", f"corpus repo {repo_relative} not found")
        recorded = recorded_map.get(repo_relative)
        with tempfile.TemporaryDirectory(prefix="sr-bench-") as scratch:
            config = load_config(None, repo, None)
            config.set("output.dir", str(Path(scratch) / "out"))
            from .pipeline.run import run_scan

            outcome = run_scan(
                config, recorded_dir=recorded, operator=operator or "benchmark"
            )
            partial = partial or any(
                error["code"] == "partial_run" for error in outcome.report["errors"]
            )
            repo_findings = list(outcome.report["findings"])
            repo_row = {
                "repo": repo_relative,
                "mode": outcome.report["run"]["mode"],
                "config_hash": outcome.report["run"]["config_hash"],
                "truncated": bool(outcome.report["run"]["counters"].get("truncated")),
                "delivered": len(outcome.report["findings"]),
            }

        repo_matched: set[int] = set()
        kept: list[_Delivered] = []
        for finding in repo_findings:
            delivered_item = _Delivered(
                severity=finding["severity"],
                language=finding["language"],
                category=finding["category"],
                file=finding["location"]["file"],
                line=finding["location"]["line_start"],
                finding_id=finding["finding_id"],
                matched_label=None,
            )
            # Each label is consumed once: a second finding on the same label
            # is a duplicate, and the dedup metric already owns that question.
            hit = next(
                (
                    index
                    for index, label in enumerate(corpus.labels)
                    if label.repo == repo_relative
                    and index not in repo_matched
                    and _matches(label, finding)
                ),
                None,
            )
            if hit is not None:
                delivered_item.matched_label = hit
                repo_matched.add(hit)
            kept.append(delivered_item)
        delivered.extend(kept)
        repo_row["true_positives"] = len(repo_matched)
        repo_row["false_positives"] = len(kept) - len(repo_matched)
        per_repo.append(repo_row)

    total_labels = len(corpus.labels)
    true_positives = sum(1 for item in delivered if item.matched_label is not None)
    false_positives = [item for item in delivered if item.matched_label is None]
    delivered_count = len(delivered)
    precision = round(true_positives / delivered_count, 4) if delivered_count else None
    recall = round(true_positives / total_labels, 4) if total_labels else None

    precision_by_band: dict[str, Any] = {}
    for band in SEVERITY_BANDS:
        band_delivered = [item for item in delivered if item.severity == band]
        band_true = sum(
            1 for item in band_delivered if item.matched_label is not None
        )
        precision_by_band[band] = (
            round(band_true / len(band_delivered), 4) if band_delivered else None
        )

    recall_by_band: dict[str, Any] = {}
    for band in SEVERITY_BANDS:
        band_labels = [
            index for index, label in enumerate(corpus.labels) if label.severity == band
        ]
        if not band_labels:
            recall_by_band[band] = None
            continue
        band_hits = sum(
            1
            for index in band_labels
            if any(item.matched_label == index for item in delivered)
        )
        recall_by_band[band] = round(band_hits / len(band_labels), 4)

    precision_by_language: dict[str, Any] = {}
    for language in sorted({item.language for item in delivered}):
        lang_delivered = [item for item in delivered if item.language == language]
        lang_true = sum(1 for item in lang_delivered if item.matched_label is not None)
        precision_by_language[language] = (
            round(lang_true / len(lang_delivered), 4) if lang_delivered else None
        )

    record: dict[str, Any] = {
        "schema_version": RECORD_SCHEMA_VERSION,
        "kind": "benchmark_record",
        "created_at": utc_now(),
        "tool_version": __version__,
        "corpus": {
            "name": corpus.name,
            "root": str(corpus.root),
            "commit": corpus.commit,
            "role": corpus.role,
            "labels": total_labels,
            "clean_repos": [repo for repo, _ in corpus.clean_repos],
        },
        "runs": per_repo,
        "metrics": {
            "labels": total_labels,
            "true_positives": true_positives,
            "false_positives": len(false_positives),
            "missed": total_labels - true_positives,
            "delivered": delivered_count,
            "precision": precision,
            "recall": recall,
            "precision_by_band": precision_by_band,
            "recall_by_band": recall_by_band,
            "precision_by_language": precision_by_language,
            "partial": partial,
        },
        "digests": {
            "rule_pack": rule_pack_digest(rules_dir()),
            "scanner_lock": _scanner_lock_digest(),
        },
        "prompt_template_versions": prompt_versions(),
        "false_positive_findings": [
            {
                "finding_id": item.finding_id,
                "category": item.category,
                "file": item.file,
                "line": item.line,
                "severity": item.severity,
                "language": item.language,
            }
            for item in false_positives
        ],
        "missed_labels": [
            {
                "repo": label.repo,
                "category": label.category,
                "file": label.file,
                "line": label.line,
                "note": label.note,
            }
            for index, label in enumerate(corpus.labels)
            if not any(item.matched_label == index for item in delivered)
        ],
    }
    return record


def _scanner_lock_digest() -> str:
    lock = Path(__file__).resolve().parents[3] / "tools" / "versions.lock.json"
    if lock.is_file():
        return sha256_text(lock.read_text(encoding="utf-8"))
    return sha256_text("no-lock")
