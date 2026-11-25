"""Benchmark harness tests (§10.4, §12.10): measured, pinned, disclosed."""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path

from security_review.benchmark import Corpus, load_corpus, run_benchmark
from security_review.cli import main
from security_review.errors import SrError

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "tests" / "corpora" / "fixture-corpus.json"
RECORDINGS = ROOT / "tests" / "corpora" / "recordings"


def _recorded_map(corpus: Corpus) -> dict[str, Path | None]:
    mapping: dict[str, Path | None] = {}
    for repo in {label.repo for label in corpus.labels} | {
        repo for repo, _ in corpus.clean_repos
    }:
        candidate = RECORDINGS / Path(repo).stem
        mapping[repo] = candidate if candidate.is_dir() else None
    return mapping


class BenchmarkTests(unittest.TestCase):
    def test_the_fixture_corpus_measures_perfectly_on_recorded_output(self) -> None:
        corpus = load_corpus(CORPUS)
        record = run_benchmark(corpus, recorded_map=_recorded_map(corpus))
        metrics = record["metrics"]
        self.assertEqual(metrics["labels"], 4)
        self.assertEqual(metrics["true_positives"], 4)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["precision"], 1.0)
        self.assertFalse(metrics["partial"])

    def test_the_record_names_a_commit_and_all_digests(self) -> None:
        # §12.10: a benchmark result that cannot name its corpus commit is
        # discarded, and the record must carry the digests and timings.
        corpus = load_corpus(CORPUS)
        record = run_benchmark(corpus, recorded_map=_recorded_map(corpus))
        self.assertTrue(record["corpus"]["commit"])
        self.assertEqual(len(record["digests"]["rule_pack"]), 64)
        self.assertEqual(len(record["digests"]["scanner_lock"]), 64)
        self.assertIn("triage", record["prompt_template_versions"])
        self.assertEqual(record["kind"], "benchmark_record")

    def test_a_corpus_without_a_commit_is_refused(self) -> None:
        corpus = load_corpus(CORPUS)
        unpinned = Corpus(
            name=corpus.name,
            root=corpus.root,
            role=corpus.role,
            labels=corpus.labels,
            clean_repos=[],
            commit=None,
        )
        with self.assertRaises(SrError) as caught:
            run_benchmark(unpinned, recorded_map={})
        self.assertEqual(caught.exception.code, "corpus_commit_missing")

    def test_the_clean_repo_produces_no_false_positives(self) -> None:
        corpus = load_corpus(CORPUS)
        record = run_benchmark(corpus, recorded_map=_recorded_map(corpus))
        by_repo = {row["repo"]: row for row in record["runs"]}
        clean = by_repo["tests/fixtures/repos/secure-service"]
        self.assertEqual(clean["delivered"], 0)
        self.assertEqual(clean["false_positives"], 0)
        self.assertEqual(record["false_positive_findings"], [])

    def test_the_cli_benchmark_prints_the_recorded_line(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(
                [
                    "benchmark",
                    "--corpus",
                    str(CORPUS),
                    "--from",
                    str(RECORDINGS),
                    "--output",
                    str(ROOT / ".security-review" / "benchmark.json"),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("precision 1.0", err.getvalue())
        self.assertIn("recall 1.0", err.getvalue())


if __name__ == "__main__":
    unittest.main()
