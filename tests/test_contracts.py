"""Contract tests: schemas, config validation, adapters, redaction (§5.5, §9)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from security_review.config import default_config, load_config
from security_review.errors import AdapterError, ConfigError
from security_review.paths import schema_dir
from security_review.redact import looks_secret, redact_text
from security_review.schema import SchemaStore, validate_document

from security_review.adapters.gitleaks import GitleaksAdapter
from security_review.adapters.grype import GrypeAdapter
from security_review.adapters.osv import OsvScannerAdapter
from security_review.adapters.semgrep import SemgrepAdapter
from security_review.adapters.trufflehog import TruffleHogAdapter

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "tests" / "contract"
RUN_ID = "0123456789abcdef"


class SchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SchemaStore(schema_dir())

    def test_all_contracts_are_present(self) -> None:
        self.assertEqual(
            self.store.names(),
            [
                "config.schema.json",
                "envelope.schema.json",
                "finding.schema.json",
                "manifest.schema.json",
                "mapping.schema.json",
                "report.schema.json",
                "versions-lock.schema.json",
            ],
        )

    def test_envelope_requires_every_contract_field(self) -> None:
        errors = self.store.check({}, "envelope.schema.json")
        self.assertTrue(any("envelope_version" in error for error in errors))

    def test_unknown_property_is_rejected(self) -> None:
        envelope = SemgrepAdapter().parse(
            json.loads((CONTRACT / "semgrep.json").read_text()), RUN_ID
        )[0]
        envelope["unexpected"] = True
        errors = self.store.check(envelope, "envelope.schema.json")
        self.assertTrue(any("unexpected property" in error for error in errors))

    def test_default_config_satisfies_the_config_contract(self) -> None:
        config = default_config(Path("/tmp/repo"), ["python"])
        validate_document(config.data, schema_dir(), "config.schema.json")

    def test_unknown_config_key_fails_the_run(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(
                _write_temporary_config({"version": "0.1.0", "scannerz": {}}),
                Path("/tmp/repo"),
                ["python"],
            )

    def test_finding_schema_accepts_the_pipeline_shape(self) -> None:
        finding = json.loads((ROOT / "tests" / "golden" / "finding.json").read_text())
        validate_document(finding, schema_dir(), "finding.schema.json")

    def test_report_schema_rejects_an_assertion_of_safety(self) -> None:
        report = json.loads((ROOT / "tests" / "golden" / "report.json").read_text())
        report["verdict"]["asserts_secure"] = True
        errors = self.store.check(report, "report.schema.json")
        self.assertTrue(any("asserts_secure" in error for error in errors))


class ConfigTests(unittest.TestCase):
    def test_typo_in_a_scanner_flag_is_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(
                _write_temporary_config(
                    {"version": "0.1.0", "scanners": {"semgrep": {"timeout_secondz": 5}}}
                ),
                Path("/tmp/repo"),
                ["python"],
            )

    def test_default_config_is_modo_zero_ready(self) -> None:
        config = default_config(Path("/tmp/repo"), ["python"])
        self.assertEqual(config.get("llm.provider"), "none")
        self.assertEqual(config.get("execution.mode"), "static-only")
        self.assertEqual(config.get("output.formats"), ["json", "markdown", "sarif"])

    def test_config_hash_is_stable(self) -> None:
        left = default_config(Path("/tmp/repo"), ["python"])
        right = default_config(Path("/tmp/repo"), ["python"])
        self.assertEqual(left.hash(), right.hash())


class AdapterTests(unittest.TestCase):
    def test_semgrep_maps_every_result_to_a_valid_envelope(self) -> None:
        document = json.loads((CONTRACT / "semgrep.json").read_text())
        envelopes = SemgrepAdapter().parse(document, RUN_ID)
        self.assertEqual(len(envelopes), 2)
        for envelope in envelopes:
            validate_document(envelope, schema_dir(), "envelope.schema.json")
        self.assertEqual(envelopes[0]["rule_id"], "SR-0001")
        self.assertEqual(envelopes[0]["location"]["line_start"], 13)

    def test_semgrep_shape_change_aborts_the_run(self) -> None:
        with self.assertRaises(AdapterError):
            SemgrepAdapter().parse({"oops": []}, RUN_ID)

    def test_semgrep_snippet_is_redacted_at_ingestion(self) -> None:
        document = {
            "results": [
                {
                    "check_id": "rules.python.sr-0001",
                    "path": "app.py",
                    "start": {"line": 13},
                    "end": {"line": 13},
                    "extra": {
                        "message": "x",
                        "severity": "ERROR",
                        "lines": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # leak',
                        "metadata": {"id": "SR-0001", "category": "MAP-001"},
                    },
                }
            ]
        }
        envelope = SemgrepAdapter().parse(document, RUN_ID)[0]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(envelope))

    def test_every_adapter_redacts_the_message_at_the_envelope(self) -> None:
        from security_review.adapters.base import envelope as build_envelope

        envelope = build_envelope(
            run_id=RUN_ID,
            scanner="unit",
            scanner_version="1",
            rule_id="SR-0001",
            native_id="n",
            category="MAP-001",
            message="flag value ghp_16C7e42F292c6912E7710c838347Ae178B4a leaked",
            file="app.py",
            line_start=1,
        )
        self.assertNotIn("ghp_", envelope["message"])

    def test_a_relative_rule_pack_resolves_against_the_skill_directory(self) -> None:
        from security_review.adapters.semgrep import SemgrepAdapter
        from security_review.errors import AdapterError as AdapterErrorBase
        from security_review.paths import skill_dir

        resolved = SemgrepAdapter._resolve_pack("rules/semgrep/")
        self.assertEqual(
            Path(resolved), (skill_dir() / "rules" / "semgrep").resolve()
        )
        self.assertTrue(Path(resolved).is_dir())
        with self.assertRaises(AdapterErrorBase):
            SemgrepAdapter._resolve_pack("rules/does-not-exist/")

    def test_gitleaks_never_carries_the_raw_secret(self) -> None:
        document = json.loads((CONTRACT / "gitleaks.json").read_text())
        envelope = GitleaksAdapter().parse(document, RUN_ID)[0]
        validate_document(envelope, schema_dir(), "envelope.schema.json")
        serialized = json.dumps(envelope)
        self.assertNotIn("s3cr3t-pa55word-prod", serialized)
        self.assertTrue(envelope["secret"]["redacted"].startswith("[REDACTED]"))

    def test_trufflehog_parses_json_lines(self) -> None:
        text = (CONTRACT / "trufflehog.jsonl").read_text()
        envelopes = TruffleHogAdapter().parse_lines(text, RUN_ID)
        self.assertEqual(len(envelopes), 1)
        validate_document(envelopes[0], schema_dir(), "envelope.schema.json")
        self.assertNotIn("s3cr3t-pa55word-prod", json.dumps(envelopes[0]))

    def test_grype_carries_package_identity(self) -> None:
        document = json.loads((CONTRACT / "grype.json").read_text())
        envelope = GrypeAdapter().parse(document, RUN_ID)[0]
        validate_document(envelope, schema_dir(), "envelope.schema.json")
        self.assertEqual(envelope["package"]["purl"], "pkg:pypi/jinja2@2.11.2")

    def test_osv_carries_fixed_versions(self) -> None:
        document = json.loads((CONTRACT / "osv-scanner.json").read_text())
        envelope = OsvScannerAdapter().parse(document, RUN_ID)[0]
        validate_document(envelope, schema_dir(), "envelope.schema.json")
        self.assertEqual(envelope["package"]["fixed_versions"], ["2.11.3"])

    def test_a_secret_scanner_never_sets_a_raw_value(self) -> None:
        document = json.loads((CONTRACT / "gitleaks.json").read_text())
        envelope = GitleaksAdapter().parse(document, RUN_ID)[0]
        self.assertNotIn("Secret", envelope)


class RedactionTests(unittest.TestCase):
    def test_provider_shaped_secret_is_redacted(self) -> None:
        text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        self.assertIn("[REDACTED]", redact_text(text))

    def test_placeholder_is_not_a_secret(self) -> None:
        self.assertFalse(looks_secret("changeme"))
        self.assertFalse(looks_secret("${DATABASE_PASSWORD}"))

    def test_high_entropy_value_is_a_secret(self) -> None:
        self.assertTrue(looks_secret("Zx81kLq0pQz7Vb3Nm5Rt9Wc"))

    def test_bearer_header_is_redacted(self) -> None:
        text = "Authorization: Bearer ghs_16C7e42F292c6912E7710c838347Ae178B4a"
        out = redact_text(text)
        self.assertNotIn("ghs_", out)

    def test_basic_auth_url_is_redacted(self) -> None:
        out = redact_text("curl https://user:SuperSecret9@api.internal.example.com/v1")
        self.assertNotIn("SuperSecret9", out)

    def test_provider_tokens_beyond_github_pat_are_redacted(self) -> None:
        for token in (
            "ghs_16C7e42F292c6912E7710c838347Ae178B4a",
            "glpat-AbCdEfGhIjKlMnOpQrSt",
            "npm_" + "a1B2c3D4e5F6g7H8i9JkLmNoPqRsTuVwXyZ0",
        ):
            self.assertNotIn(token, redact_text(f"TOKEN={token}"))

    def test_redaction_runs_to_a_fixed_point(self) -> None:
        # A nested shape is under-matched by a single ordered pass (§11.6);
        # the shipped payload must never be partially redacted.
        text = '"password": "Bearer ghs_16C7e42F292c6912E7710c838347Ae178B4a"'
        out = redact_text(text)
        self.assertEqual(redact_text(out), out)
        self.assertNotIn("ghs_", out)


def _write_temporary_config(document) -> Path:
    import tempfile
    import yaml

    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".yaml", delete=False, encoding="utf-8"
    )
    yaml.safe_dump(document, handle)
    handle.close()
    return Path(handle.name)


if __name__ == "__main__":
    unittest.main()
