"""CLI contract tests (§5.9): exit codes, JSON output, and error catalogue."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from security_review.cli import main
from security_review.config import load_config

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT / "tests/fixtures/repos/vulnerable-service"
RECORDED = ROOT / "tests/contract"


def run_cli(*argv: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue() + err.getvalue()


class CliTests(unittest.TestCase):
    def test_version_reports_the_rule_pack_digest(self) -> None:
        code, output = run_cli("--json", "version")
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["skill"], "0.1.0")
        self.assertEqual(payload["rules"], 12)
        self.assertEqual(len(payload["rule_pack_digest"]), 64)

    def test_languages_json_lists_tiers(self) -> None:
        code, output = run_cli("languages", "--format", "json")
        self.assertEqual(code, 0)
        rows = json.loads(output)
        python = next(row for row in rows if row["language"] == "python")
        self.assertEqual(python["tier"], "A")
        self.assertEqual(python["graduation"], [])

    def test_rules_list_includes_every_rule(self) -> None:
        code, output = run_cli("rules", "list")
        self.assertEqual(code, 0)
        self.assertIn("SR-0001", output)
        self.assertIn("SR-0012", output)

    def test_unknown_rule_exits_with_the_unknown_id_code(self) -> None:
        code, output = run_cli("rules", "show", "SR-9999")
        self.assertEqual(code, 9)
        self.assertIn("unknown_rule", output)

    def test_selftest_passes_without_scanner_binaries(self) -> None:
        code, output = run_cli("selftest")
        self.assertEqual(code, 0, output)

    def test_unknown_mapping_exits_with_its_own_code(self) -> None:
        code, output = run_cli("rules", "show")
        self.assertEqual(code, 9)

    def test_verify_reports_a_missing_manifest(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            code, output = run_cli("verify", directory)
            self.assertEqual(code, 6)
            self.assertIn("manifest not found", output)

    def test_a_revoked_rule_pack_digest_exits_8(self) -> None:
        import json as json_module

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            from security_review.pipeline.run import run_scan

            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(Path(directory) / "run"))
            run_scan(config, recorded_dir=RECORDED)
            digest = json_module.loads(
                (Path(directory) / "run" / "manifest.json").read_text(encoding="utf-8")
            )["rule_pack_digest"]
            revocation_list = Path(directory) / "revoked.txt"
            revocation_list.write_text(
                f"# published revocations\n{digest}\n", encoding="utf-8"
            )
            code, output = run_cli(
                "verify", str(Path(directory) / "run"), "--revoked", str(revocation_list)
            )
            self.assertEqual(code, 8)
            self.assertIn("rule pack digest is revoked", output)

    def test_a_missing_revocation_list_is_a_clean_error(self) -> None:
        code, output = run_cli(
            "verify", ".", "--revoked", str(ROOT / "does-not-exist.txt")
        )
        self.assertEqual(code, 5)
        self.assertIn("revocation_list_missing", output)

    def test_an_os_error_exits_one_clean_line_not_a_traceback(self) -> None:
        # §10.7 keeps the error catalogue closed: a failure outside it still
        # prints one pipeline line and exits 5 — never a traceback.
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            blocker = Path(directory) / "not-a-directory"
            blocker.write_text("x", encoding="utf-8")
            code, output = run_cli(
                "benchmark",
                "--corpus",
                str(ROOT / "tests" / "corpora" / "fixture-corpus.json"),
                "--output",
                str(blocker / "benchmark.json"),
            )
        self.assertEqual(code, 5)
        self.assertIn("pipeline_error:", output)
        self.assertNotIn("Traceback", output)

    def test_doctor_json_is_machine_readable(self) -> None:
        code, output = run_cli("--json", "doctor", "--repo", str(ROOT))
        payload = json.loads(output)
        self.assertIn("ready", payload)
        self.assertIn("checks", payload)
        self.assertIn(code, (0, 3))

    def test_demo_replays_the_bundled_recorded_run(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            code, output = run_cli("demo", "--output-dir", directory)
            self.assertEqual(code, 1)
            self.assertIn("demo: 4 finding(s)", output)
            self.assertTrue((Path(directory) / "report.json").is_file())
            self.assertTrue((Path(directory) / "manifest.json").is_file())

    def test_evidence_reports_exact_citations(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            run_cli("demo", "--output-dir", directory)
            code, output = run_cli("evidence", directory)
            self.assertEqual(code, 0)
            self.assertIn("4/4 citation(s) exact", output)

    def test_evidence_fails_when_a_citation_is_stale(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            run_cli("demo", "--output-dir", directory)
            report_path = Path(directory) / "report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["findings"][0]["location"]["line_start"] = 9999
            report["findings"][0]["evidence"]["citations"] = []
            report_path.write_text(json.dumps(report), encoding="utf-8")
            code, output = run_cli("evidence", directory)
            self.assertEqual(code, 6)
            self.assertIn("do not trust this report", output)

    def test_clean_requires_confirmation_before_pruning_everything(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            code, output = run_cli(
                "clean", "--output-dir", directory, "--older-than", "0"
            )
            self.assertEqual(code, 2)
            self.assertIn("confirmation_required", output)

    def test_suppress_list_is_json_capable(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            code, output = run_cli(
                "--json",
                "suppress",
                "list",
                "--repo",
                str(Path(directory)),
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output), [])

    def test_baseline_init_without_a_report_fails_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            code, output = run_cli(
                "baseline",
                "init",
                "--repo",
                str(ROOT),
                "--output",
                str(Path(directory) / "baseline.json"),
            )
            self.assertIn(code, (2, 5))
            self.assertIn("findings_missing", output)

    def test_config_typo_fails_with_the_config_exit_code(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            config = Path(directory) / "config.yaml"
            config.write_text("version: '0.1.0'\nscannerz: {}\n", encoding="utf-8")
            code, output = run_cli(
                "scan", "--repo", str(ROOT), "--config", str(config), "--output-dir", directory
            )
            self.assertEqual(code, 2)
            self.assertIn("config_invalid", output)


if __name__ == "__main__":
    unittest.main()
