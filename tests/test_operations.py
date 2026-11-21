"""Baseline, suppression, and maintenance behaviour (§4.7, §5.2, §5.9)."""

from __future__ import annotations

import tempfile
import time
import unittest
from datetime import date, timedelta
from pathlib import Path

import yaml

from security_review import baseline, maintenance, suppressions
from security_review.config import default_config
from security_review.errors import ConfigError
from security_review.manifest import verify_run as maintenance_verify

ROOT = Path(__file__).resolve().parent.parent


def _finding(fingerprint: str, rule_id: str = "SR-0001", path: str = "app.py") -> dict:
    return {
        "fingerprint": fingerprint,
        "rule_id": rule_id,
        "location": {"file": path},
    }


class BaselineTests(unittest.TestCase):
    def test_classify_and_fixed(self) -> None:
        baseline_value = baseline.Baseline(fingerprints={"a" * 64, "b" * 64})
        self.assertEqual(baseline_value.classify("a" * 64), "existing")
        self.assertEqual(baseline_value.classify("c" * 64), "new")
        self.assertEqual(baseline_value.fixed(["a" * 64]), ["b" * 64])

    def test_write_and_load_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            path = Path(directory) / "baseline.json"
            baseline.write(
                [_finding("a" * 64), _finding("b" * 64)],
                path,
                commit_sha="deadbeef",
                rule_pack_digest="0" * 64,
            )
            loaded = baseline.load(path)
            assert loaded is not None
            self.assertEqual(loaded.fingerprints, {"a" * 64, "b" * 64})
            self.assertEqual(loaded.commit_sha, "deadbeef")

    def test_a_bad_version_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            path = Path(directory) / "baseline.json"
            path.write_text('{"version": "9", "fingerprints": []}', encoding="utf-8")
            with self.assertRaises(ConfigError):
                baseline.load(path)

    def test_states_are_unknown_without_a_baseline(self) -> None:
        findings = [_finding("a" * 64)]
        counts = baseline.apply_states(findings, None)
        self.assertEqual(counts["unknown"], 1)
        self.assertEqual(findings[0]["state"], "unknown")

    def test_a_tampered_baseline_is_refused(self) -> None:
        import json

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            path = Path(directory) / "baseline.json"
            baseline.write(
                [_finding("a" * 64), _finding("b" * 64)],
                path,
            )
            document = json.loads(path.read_text(encoding="utf-8"))
            document["fingerprints"].append("c" * 64)
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaises(ConfigError):
                baseline.load(path)

    def test_states_count_new_existing_and_fixed(self) -> None:
        findings = [_finding("a" * 64), _finding("c" * 64)]
        counts = baseline.apply_states(
            findings, baseline.Baseline(fingerprints={"a" * 64, "b" * 64})
        )
        self.assertEqual(counts["new"], 1)
        self.assertEqual(counts["existing"], 1)
        self.assertEqual(counts["fixed"], 1)

    def test_auto_resolves_to_the_output_directory(self) -> None:
        config = default_config(ROOT, ["python"])
        config.set("repo.baseline_ref", "auto")
        config.set("output.dir", str(ROOT / ".security-review"))
        self.assertEqual(
            baseline.baseline_path(config, ROOT),
            ROOT / ".security-review" / baseline.BASELINE_NAME,
        )


class SuppressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-")
        self.root = Path(self.directory.name)
        self.config = default_config(self.root, ["python"])

    def tearDown(self) -> None:
        self.directory.cleanup()

    def _expiry(self, days: int = 30) -> str:
        return (date.today() + timedelta(days=days)).isoformat()

    def test_add_and_list_round_trip(self) -> None:
        entry = suppressions.add(
            self.config,
            self.root,
            rule_id="SR-0001",
            path="app.py",
            reason="Accepted risk while the parameterised query migration lands.",
            owner="appsec",
            expires=self._expiry(),
        )
        self.assertEqual(entry.rule_id, "SR-0001")
        rows = suppressions.listing(self.config, self.root)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["expired"])

    def test_a_short_reason_is_refused(self) -> None:
        with self.assertRaises(ConfigError):
            suppressions.add(
                self.config,
                self.root,
                rule_id="SR-0001",
                path="app.py",
                reason="too short",
                owner="appsec",
                expires=self._expiry(),
            )

    def test_an_owner_is_required(self) -> None:
        with self.assertRaises(ConfigError):
            suppressions.add(
                self.config,
                self.root,
                rule_id="SR-0001",
                path="app.py",
                reason="Accepted risk while the parameterised query migration lands.",
                owner="",
                expires=self._expiry(),
            )

    def test_an_expired_entry_is_refused_on_load(self) -> None:
        path = self.root / ".security-review-ignore.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "suppressions": [
                        {
                            "rule_id": "SR-0001",
                            "path": "app.py",
                            "reason": "An old accepted risk that should not linger.",
                            "owner": "appsec",
                            "expires": (date.today() - timedelta(days=1)).isoformat(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        accepted, errors = suppressions.load(self.config, self.root)
        self.assertEqual(accepted, [])
        self.assertEqual(errors[0]["code"], "suppression_rejected")

    def test_matching_uses_the_path_glob(self) -> None:
        entry = suppressions.Suppression(
            "SR-0001", "app/*.py", "reason long enough to be valid", "appsec", "2099-01-01"
        )
        self.assertTrue(suppressions.matches(entry, _finding("a" * 64, path="app/x.py")))
        self.assertFalse(
            suppressions.matches(entry, _finding("a" * 64, path="service/x.py"))
        )


class ManifestVerificationTests(unittest.TestCase):
    def test_an_artefact_path_that_escapes_the_run_dir_is_refused(self) -> None:
        import json

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            run = Path(directory) / "run"
            run.mkdir()
            outside = Path(directory) / "outside.txt"
            outside.write_text("probe", encoding="utf-8")
            (run / "manifest.json").write_text(
                json.dumps(
                    {"outputs": [{"path": "../outside.txt", "sha256": "0" * 64}]}
                ),
                encoding="utf-8",
            )
            ok, messages = maintenance_verify(run)
            self.assertFalse(ok)
            self.assertIn("escapes the run directory", messages[-1])

    def test_an_absolute_artefact_path_is_refused(self) -> None:
        import json

        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            run = Path(directory) / "run"
            run.mkdir()
            (run / "manifest.json").write_text(
                json.dumps(
                    {
                        "outputs": [
                            {"path": str(Path(directory) / "etc" / "passwd"), "sha256": "0" * 64}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            ok, messages = maintenance_verify(run)
            self.assertFalse(ok)
            self.assertIn("escapes the run directory", messages[-1])


class MaintenanceTests(unittest.TestCase):
    def test_age_units(self) -> None:
        self.assertEqual(maintenance.parse_age("7"), 7 * 86400)
        self.assertEqual(maintenance.parse_age("7d"), 7 * 86400)
        self.assertEqual(maintenance.parse_age("12h"), 12 * 3600)
        self.assertEqual(maintenance.parse_age("30m"), 30 * 60)
        with self.assertRaises(ConfigError):
            maintenance.parse_age("soon")

    def test_cache_clean_removes_only_old_entries(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            root = Path(directory)
            old = root / "old"
            new = root / "new"
            old.mkdir()
            new.mkdir()
            (old / "entry.json").write_text("{}", encoding="utf-8")
            (new / "entry.json").write_text("{}", encoding="utf-8")
            ancient = time.time() - 10 * 86400
            for path in (old, old / "entry.json"):
                import os

                os.utime(path, (ancient, ancient))
            removed = maintenance.clean_cache(root, 7 * 86400)
            self.assertEqual(removed, [str(old)])
            self.assertFalse(old.exists())
            self.assertTrue(new.exists())

    def test_clean_output_touches_only_known_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            root = Path(directory)
            (root / "report.md").write_text("# report", encoding="utf-8")
            (root / "notes.txt").write_text("user content", encoding="utf-8")
            removed = maintenance.clean_output(root, 0)
            self.assertEqual(removed, [str(root / "report.md")])
            self.assertTrue((root / "notes.txt").is_file())

    def test_clean_output_requires_the_directory(self) -> None:
        with self.assertRaises(ConfigError):
            maintenance.clean_output(ROOT / ".does-not-exist", 0)


if __name__ == "__main__":
    unittest.main()
