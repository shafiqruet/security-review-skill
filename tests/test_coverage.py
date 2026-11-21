"""Coverage ledger: every file and every exclusion is recorded (§2.2)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from security_review.config import load_config
from security_review.pipeline.coverage import build_ledger
from security_review.pipeline.recon import recon
from security_review.pipeline.run import run_scan

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT / "tests" / "fixtures" / "repos" / "vulnerable-service"
RECORDED = ROOT / "tests" / "contract"


class CoverageTests(unittest.TestCase):
    def test_scan_writes_a_per_file_ledger(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(out))
            run_scan(config, recorded_dir=RECORDED)
            ledger = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(ledger["summary"]["files_analyzed"], 4)
            self.assertEqual(len(ledger["files"]), 4)
            self.assertTrue(all(row["status"] == "analyzed" for row in ledger["files"]))
            self.assertEqual(len(ledger["rules"]), 12)
            self.assertIn("semgrep", ledger["analyzers"]["applied"])

    def test_every_exclusion_carries_a_reason(self) -> None:
        config = load_config(None, REPO, ["python"])
        config.set("scope.exclude_paths", ["app.py"])
        result = recon(config)
        ledger = build_ledger(
            result, applied=[], skipped=[], rules=[], mode=0
        )
        excluded = {row["path"]: row["reason"] for row in ledger["excluded"]}
        self.assertIn("app.py", excluded)
        self.assertIn("excluded by", excluded["app.py"])
        self.assertEqual(ledger["summary"]["files_analyzed"], 3)

    def test_an_unavailable_analyzer_is_recorded_not_omitted(self) -> None:
        config = load_config(None, REPO, ["python"])
        result = recon(config)
        ledger = build_ledger(
            result,
            applied=["semgrep"],
            skipped=[{"analyzer": "grype", "reason": "unavailable"}],
            rules=["SR-0001"],
            mode=1,
        )
        self.assertEqual(ledger["analyzers"]["applied"], ["semgrep"])
        self.assertEqual(ledger["analyzers"]["skipped"][0]["analyzer"], "grype")

    def test_the_cli_prints_the_ledger_summary(self) -> None:
        from tests.test_cli import run_cli

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            run_cli("demo", "--output-dir", directory)
            code, output = run_cli("coverage", directory)
            self.assertEqual(code, 0)
            self.assertIn("4/4 file(s) analysed", output)
            self.assertIn("applied:", output)


if __name__ == "__main__":
    unittest.main()
