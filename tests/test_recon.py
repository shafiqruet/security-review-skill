"""Recon tests: exclusions, language tiers, entry points (§2.2, §2.6)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from security_review.config import default_config
from security_review.pipeline.recon import recon

ROOT = Path(__file__).resolve().parent.parent


class ReconTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-")
        self.root = Path(self.directory.name)
        (self.root / "app.py").write_text(
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\ndef x():\n    pass\n",
            encoding="utf-8",
        )
        (self.root / "notes.bin").write_bytes(b"\x00\x01\x02binary")
        (self.root / "node_modules").mkdir()
        (self.root / "node_modules" / "dep.js").write_text("var x = 1;\n", encoding="utf-8")
        (self.root / "huge.py").write_text("#" * 5000, encoding="utf-8")
        os.symlink(self.root / "app.py", self.root / "linked.py")

    def tearDown(self) -> None:
        self.directory.cleanup()

    def test_exclusions_are_recorded_with_a_reason(self) -> None:
        config = default_config(self.root, ["python"])
        config.set("scope.max_file_bytes", 1024)
        result = recon(config)
        reasons = {entry["path"]: entry["reason"] for entry in result.excluded}
        self.assertIn("node_modules/dep.js", reasons)
        self.assertIn("notes.bin", reasons)
        self.assertIn("huge.py", reasons)
        self.assertIn("linked.py", reasons)
        self.assertEqual([entry.path for entry in result.entries], ["app.py"])

    def test_an_unreadable_file_is_excluded_not_fatal(self) -> None:
        import json

        config = default_config(self.root, ["python"])
        locked = self.root / "locked.py"
        locked.write_text("value = 1\n", encoding="utf-8")
        locked.chmod(0o000)
        try:
            result = recon(config)
            reasons = {entry["path"]: entry["reason"] for entry in result.excluded}
            self.assertIn("locked.py", reasons)
            self.assertIn("unreadable", reasons["locked.py"])
            self.assertEqual(
                [entry.path for entry in result.entries if entry.path == "locked.py"],
                [],
            )
        finally:
            locked.chmod(0o644)

    def test_entry_point_is_detected(self) -> None:
        config = default_config(self.root, ["python"])
        result = recon(config)
        self.assertEqual(result.entrypoints, ["app.py"])

    def test_language_tier_is_attached(self) -> None:
        config = default_config(self.root, ["python"])
        result = recon(config)
        self.assertEqual(result.languages["python"]["tier"], "A")
        self.assertIn("semgrep-taint", result.languages["python"]["tools"])

    def test_tier_override_is_recorded(self) -> None:
        config = default_config(self.root, ["python"])
        config.data["targets"][0]["tier_overrides"] = {"python": "C"}
        result = recon(config)
        self.assertEqual(result.languages["python"]["tier"], "C")
        self.assertTrue(result.languages["python"]["overridden"])


if __name__ == "__main__":
    unittest.main()
