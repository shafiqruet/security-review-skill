"""Evidence re-verification: every reported issue must exist at its cited line."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from security_review.config import load_config
from security_review.evidence import verify_run
from security_review.pipeline.run import run_scan

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT / "tests" / "fixtures" / "repos" / "vulnerable-service"
RECORDED = ROOT / "tests" / "contract"


class EvidenceTests(unittest.TestCase):
    def _run(self, repo: Path, out: Path) -> None:
        config = load_config(None, repo, ["python"])
        config.set("output.dir", str(out))
        run_scan(config, recorded_dir=RECORDED)

    def test_exact_run_verifies_every_citation(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory) / "run"
            self._run(REPO, out)
            result = verify_run(out)
            self.assertEqual(result["status"], "exact")
            self.assertEqual(result["exact"], 4)
            self.assertEqual(result["mismatched"], 0)

    def test_an_edited_line_is_a_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            repo = Path(directory) / "repo"
            shutil.copytree(REPO, repo)
            out = Path(directory) / "run"
            self._run(repo, out)
            app = repo / "app.py"
            lines = app.read_text(encoding="utf-8").splitlines()
            lines[19] = "    os.system('ping -c 1 127.0.0.1')"
            app.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = verify_run(out)
            self.assertEqual(result["status"], "mismatch")
            self.assertEqual(result["mismatched"], 1)
            self.assertEqual(result["results"][0]["status"], "mismatch")

    def test_an_invented_quote_is_a_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory) / "run"
            self._run(REPO, out)
            report_path = out / "report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["findings"][0]["evidence"]["citations"][0]["quote"] = (
                "    os.system('rm -rf /')"
            )
            report_path.write_text(json.dumps(report), encoding="utf-8")
            result = verify_run(out)
            self.assertEqual(result["status"], "mismatch")

    def test_a_missing_cited_file_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory) / "run"
            self._run(REPO, out)
            empty = Path(directory) / "empty"
            empty.mkdir()
            result = verify_run(out, repo=empty)
            self.assertEqual(result["status"], "mismatch")
            self.assertTrue(all(entry["status"] == "missing" for entry in result["results"]))

    def test_a_missing_repository_is_a_config_error(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory) / "run"
            self._run(REPO, out)
            with self.assertRaises(Exception):
                verify_run(out, repo=Path(directory) / "absent")

    def test_a_citation_that_escapes_the_repository_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            out = Path(directory) / "run"
            self._run(REPO, out)
            report_path = out / "report.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            outside = Path(directory) / "outside-secret.txt"
            outside.write_text("marker-value", encoding="utf-8")
            for path in (
                "../outside-secret.txt",
                str(outside),
                "../../outside-secret.txt",
            ):
                report["findings"][0]["evidence"]["citations"][0] = {
                    "file": path,
                    "line": 1,
                    "quote": "marker-value",
                }
                report_path.write_text(json.dumps(report), encoding="utf-8")
                result = verify_run(out)
                self.assertEqual(result["results"][0]["status"], "missing")
                self.assertIn("escapes", result["results"][0]["detail"])
                self.assertEqual(result["status"], "mismatch")

    def test_scan_does_not_modify_the_reviewed_repository(self) -> None:
        def digest(root: Path) -> dict[str, str]:
            import hashlib

            return {
                str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(root.rglob("*"))
                if path.is_file()
            }

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            before = digest(REPO)
            self._run(REPO, Path(directory) / "run")
            self.assertEqual(before, digest(REPO))


if __name__ == "__main__":
    unittest.main()
