"""End-to-end pipeline tests over recorded scanner output (§4.2, §9)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from security_review.config import load_config
from security_review.errors import ExitCode
from security_review.manifest import verify_run
from security_review.paths import schema_dir
import yaml

from security_review import baseline
from security_review.pipeline.run import run_scan, run_triage
from security_review.schema import validate_document

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT / "tests/fixtures/repos/vulnerable-service"
RECORDED = ROOT / "tests/contract"


def recon_stub():
    from types import SimpleNamespace

    return SimpleNamespace(root=REPO)


class PipelineTests(unittest.TestCase):
    def _scan(self, out: Path):
        config = load_config(None, REPO, ["python"])
        config.set("output.dir", str(out))
        return run_scan(config, recorded_dir=RECORDED)

    def test_report_and_manifest_satisfy_their_contracts(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            outcome = self._scan(Path(directory))
            validate_document(outcome.report, schema_dir(), "report.schema.json")
            validate_document(outcome.manifest, schema_dir(), "manifest.schema.json")
            for finding in outcome.report["findings"]:
                validate_document(finding, schema_dir(), "finding.schema.json")

    def test_findings_json_is_schema_valid(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            self._scan(Path(directory))
            document = json.loads(
                (Path(directory) / "findings.json").read_text(encoding="utf-8")
            )
            self.assertTrue(document)
            for finding in document:
                validate_document(finding, schema_dir(), "finding.schema.json")

    def test_the_high_and_critical_findings_fail_the_gate(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            outcome = self._scan(Path(directory))
            self.assertEqual(outcome.exit_code, ExitCode.GATE_FAILED)

    def test_a_secret_never_reaches_an_artifact(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            outcome = self._scan(Path(directory))
            for path in Path(directory).glob("*"):
                if path.suffix not in {".json", ".md", ".sarif"}:
                    continue
                self.assertNotIn("s3cr3t-pa55word-prod", path.read_text(encoding="utf-8"))
            self.assertNotIn(
                "s3cr3t-pa55word-prod", json.dumps(outcome.report)
            )

    def test_two_sca_scanners_merge_into_one_finding(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            outcome = self._scan(Path(directory))
            sca = [
                finding
                for finding in outcome.report["findings"]
                if finding["rule_id"] == "SR-0012"
            ]
            self.assertEqual(len(sca), 1)
            self.assertEqual(sorted(sca[0]["detected_by"]), ["grype", "osv-scanner"])
            self.assertEqual(sca[0]["evidence"]["tier"], "tool_corroborated")

    def test_verified_artifacts_pass_verification(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            self._scan(Path(directory))
            ok, messages = verify_run(Path(directory))
            self.assertTrue(ok, messages)

    def test_tampering_with_an_artifact_is_detected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            self._scan(Path(directory))
            report = Path(directory) / "report.md"
            report.write_text(report.read_text() + "\ntampered\n", encoding="utf-8")
            ok, messages = verify_run(Path(directory))
            self.assertFalse(ok)
            self.assertTrue(any("digest mismatch" in message for message in messages))

    def test_coverage_is_recorded_even_when_a_scanner_is_missing(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            outcome = self._scan(Path(directory))
            coverage = outcome.report["coverage"]
            self.assertGreater(coverage["files_analyzed"], 0)
            self.assertIn("analyzers_skipped", coverage)

    def test_baseline_marks_previous_findings_as_existing(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            first = self._scan(out)
            baseline.write(first.findings, out / "baseline.json")
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(out))
            config.set("repo.baseline_ref", str(out / "baseline.json"))
            second = run_scan(config, recorded_dir=RECORDED)
            self.assertTrue(
                all(finding["state"] == "existing" for finding in second.report["findings"])
            )
            self.assertEqual(second.report["summary"]["by_state"]["existing"], 4)
            self.assertTrue(
                any("Compared with baseline" in note for note in second.report["verdict"]["limitations"])
            )

    def test_suppression_removes_a_finding_and_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            ignore = out / "ignore.yaml"
            from datetime import date, timedelta

            ignore.write_text(
                yaml.safe_dump(
                    {
                        "suppressions": [
                            {
                                "rule_id": "SR-0001",
                                "path": "app.py",
                                "reason": "Validated by the upstream gateway before it reaches this handler.",
                                "owner": "appsec",
                                "expires": (date.today() + timedelta(days=30)).isoformat(),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(out))
            config.set("suppressions.file", str(ignore))
            config.set("suppressions.max_expiry_days", 90)
            outcome = run_scan(config, recorded_dir=RECORDED)
            self.assertEqual(outcome.report["summary"]["total"], 3)
            self.assertEqual(len(outcome.report["suppressions"]), 1)
            self.assertEqual(outcome.report["suppressions"][0]["owner"], "appsec")

    def test_report_shows_a_manual_safe_pattern_not_a_patch(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            self._scan(out)
            report = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("Manual safe pattern (not applied)", report)
            self.assertIn("subprocess.run", report)
            self.assertIn("never edits the repository", report)

    def test_a_swapped_report_from_another_run_is_detected(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            self._scan(Path(directory) / "run_a")
            self._scan(Path(directory) / "run_b")
            report_a = json.loads(
                (Path(directory) / "run_a" / "report.json").read_text(encoding="utf-8")
            )
            # Copy run A's report into run B: every per-artifact digest of B is
            # intact, so only the attestation cross-binding catches the swap.
            (Path(directory) / "run_b" / "report.json").write_text(
                json.dumps(report_a), encoding="utf-8"
            )
            ok, messages = verify_run(Path(directory) / "run_b")
            self.assertFalse(ok)
            self.assertTrue(
                any("does not belong to this run" in message for message in messages)
            )

    def test_html_rendering_is_self_contained(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(out))
            config.set("output.formats", ["json", "markdown", "sarif", "html"])
            run_scan(config, recorded_dir=RECORDED)
            document = (out / "report.html").read_text(encoding="utf-8")
            self.assertIn("<!doctype html>", document)
            self.assertIn("OS command injection", document)
            self.assertNotIn("<script", document)
            self.assertIn(
                "Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"",
                document,
            )
            self.assertIn("report.html", (out / "manifest.json").read_text())

    def test_an_unexpected_adapter_failure_degrades_instead_of_crashing(self) -> None:
        from security_review.pipeline import run as run_module
        from security_review.pipeline.run import detect

        class ExplodingAdapter:
            name = "boom"
            binary = "boom"

            def available(self) -> bool:
                return True

            def version(self) -> str:
                return "1.0"

            def run(self, *args, **kwargs):
                raise KeyError("unexpected internal state")

        config = load_config(None, REPO, ["python"])
        config.set("output.dir", str(Path(tempfile.gettempdir()) / "unused"))
        original = run_module.all_adapters
        run_module.all_adapters = lambda: [ExplodingAdapter()]
        try:
            result = detect(
                config, recon_stub(), profile="full", recorded_dir=None, run_id="0" * 16
            )
        finally:
            run_module.all_adapters = original
        self.assertTrue(result.truncated)
        self.assertEqual(result.applied, [])
        self.assertEqual(result.errors[0]["code"], "scanner_failed")

    def test_sarif_invocation_records_the_gate_exit_code(self) -> None:
        # §9.4/§12.4: invocations[0].exitCode is the pipeline's own exit
        # code, so a CI consumer reading the SARIF sees the gate outcome too.
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(Path(directory) / "out"))
            outcome = run_scan(config, recorded_dir=RECORDED)
            sarif_path = Path(directory) / "out" / "report.sarif"
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            invocation = sarif_doc["runs"][0]["invocations"][0]
            self.assertIn("exitCode", invocation)
            self.assertEqual(invocation["exitCode"], int(outcome.exit_code))
            self.assertEqual(invocation["exitCode"], 1)

    def test_raw_cache_supports_re_triage(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory)
            self._scan(out)
            self.assertTrue((out / "raw" / "envelopes.json").is_file())
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(out))
            outcome = run_triage(config, out)
            self.assertEqual(outcome.report["summary"]["total"], 4)
            self.assertEqual(outcome.exit_code, ExitCode.GATE_FAILED)

    def test_mode_zero_still_produces_a_bounded_verdict(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            config = load_config(None, REPO, ["python"])
            config.set("output.dir", str(directory))
            outcome = run_scan(config, recorded_dir=None)
            self.assertEqual(outcome.report["run"]["mode"], 0)
            self.assertFalse(outcome.report["verdict"]["asserts_secure"])
            self.assertIn(
                "no_scanner_available",
                [error["code"] for error in outcome.report["errors"]],
            )


if __name__ == "__main__":
    unittest.main()
