"""Rule-pack and mapping tests (§6, §3.4, §12.2)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml

from security_review.mappings import load_rows, verify, write_verified
from security_review.paths import references_dir, rules_dir
from security_review.rules import load_rules, rule_pack_digest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/fixtures"


class RulePackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = load_rules(rules_dir())

    def test_the_pack_contains_the_twelve_shipped_rules(self) -> None:
        self.assertEqual(
            sorted(self.rules),
            [f"SR-{number:04d}" for number in range(1, 13)],
        )

    def test_every_rule_states_its_blind_spots(self) -> None:
        for rule in self.rules.values():
            with self.subTest(rule=rule.id):
                self.assertTrue(rule.not_detected)

    def test_every_rule_has_a_manual_safe_pattern(self) -> None:
        from security_review.fixes import load_patterns

        patterns = load_patterns()
        self.assertEqual(sorted(patterns), sorted(self.rules))
        for rule_id, pattern in patterns.items():
            with self.subTest(rule=rule_id):
                self.assertTrue(pattern.safe.strip())
                self.assertTrue(pattern.language.strip())
                self.assertTrue(pattern.note.strip(), "pattern needs a note")
                self.assertGreaterEqual(len(pattern.safe.splitlines()), 1)

    def test_every_rule_has_a_vulnerable_and_safe_fixture(self) -> None:
        for rule in self.rules.values():
            directory = FIXTURES / rule.id
            with self.subTest(rule=rule.id):
                self.assertTrue(directory.is_dir(), f"missing {directory}")
                expected = list(directory.rglob("expected.yaml"))
                self.assertEqual(len(expected), 1)
                document = yaml.safe_load(expected[0].read_text())
                self.assertEqual(document["rule_id"], rule.id)
                for case in ("vulnerable", "safe"):
                    self.assertTrue(
                        any((expected[0].parent / case).rglob("*")),
                        f"{rule.id}: no {case} fixture",
                    )

    def test_every_rule_category_resolves_to_a_mapping(self) -> None:
        mappings = load_rows(verified=False)
        for rule in self.rules.values():
            with self.subTest(rule=rule.id):
                self.assertIn(rule.category, mappings)

    def test_rule_cwe_and_owasp_identifiers_are_well_formed(self) -> None:
        for rule in self.rules.values():
            with self.subTest(rule=rule.id):
                for cwe in rule.cwe:
                    self.assertRegex(cwe, r"^CWE-[0-9]{1,4}$")
                for owasp in rule.owasp:
                    self.assertRegex(owasp, r"^A(0[1-9]|10):202[15]$")

    def test_skill_ships_the_review_contract_and_validator(self) -> None:
        contract = references_dir() / "review-contract.md"
        self.assertTrue(contract.is_file())
        text = contract.read_text(encoding="utf-8")
        self.assertIn("boundary gate", text)
        self.assertIn("needs_validation", text)
        self.assertIn("Do not report", text)
        validator = ROOT / "plugins/security-review/agents/validator.md"
        self.assertTrue(validator.is_file())
        self.assertIn("Independent final verification", validator.read_text(encoding="utf-8"))

    def test_skill_states_that_it_never_auto_fixes(self) -> None:
        skill = (ROOT / "plugins/security-review/skills/security-review/SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Never auto-apply a fix", skill)
        self.assertIn("review-contract.md", skill)

    def test_pack_digest_is_stable_and_content_addressed(self) -> None:
        first = rule_pack_digest()
        second = rule_pack_digest()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)


class MappingTests(unittest.TestCase):
    def test_the_table_has_thirty_one_rows(self) -> None:
        rows = load_rows(verified=False)
        self.assertEqual(len(rows), 31)
        self.assertEqual(sorted(rows)[0], "MAP-001")
        self.assertEqual(sorted(rows)[-1], "MAP-031")

    def test_verification_marks_only_cwe_and_owasp_as_verified(self) -> None:
        rows = verify()
        for row in rows:
            with self.subTest(row=row.map_id):
                self.assertIn(row.verified, {"cwe,owasp", "none"})
                if row.verified == "cwe,owasp":
                    self.assertTrue(row.verification_axis("cwe"))
                    self.assertTrue(row.verification_axis("owasp"))
                    self.assertFalse(row.verification_axis("pci"))

    def test_verified_mapping_schema_is_satisfied(self) -> None:
        from security_review.paths import schema_dir
        from security_review.schema import validate_document

        rows = verify()
        for row in rows:
            validate_document(row.serialize(), schema_dir(), "mapping.schema.json")

    def test_an_unknown_identifier_fails_a_complete_catalogue(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            target = Path(directory)
            for name in (
                "mappings.yaml",
                "cwe-list.json",
                "owasp-top10-2021.yaml",
                "asvs-5.0.json",
                "pci-dss-4.0-requirements.yaml",
                "soc2-tsc.yaml",
                "iso27001-2022-annex-a.yaml",
            ):
                source = references_dir() / "standards" / name
                (target / name).write_text(source.read_text(), encoding="utf-8")
            (target / "owasp-top10-2021.yaml").write_text(
                yaml.safe_dump({"complete": True, "entries": ["A01:2021"]}), encoding="utf-8"
            )
            # A complete catalogue turns an unresolved identifier into an
            # error (§3.4 step 4) instead of an unverified row.
            from security_review.errors import MappingError

            with self.assertRaises(MappingError):
                verify(directory=target)

    def test_write_verified_produces_a_readable_file(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sr-test-") as directory:
            rows = verify()
            target = write_verified(rows, Path(directory))
            self.assertTrue(target.is_file())
            loaded = load_rows(verified=True, directory=Path(directory))
            self.assertEqual(len(loaded), len(rows))


if __name__ == "__main__":
    unittest.main()
