"""Scoring tests: CVSS, fusion, severity, dedup, triage (§7.9, §8)."""

from __future__ import annotations

import unittest

from security_review.scoring import dedup, fusion, rubric, triage
from security_review.scoring.cvss import (
    CvssError,
    derive_v31_vector,
    score_finding,
    score_v31,
    severity_from_score,
)


class Cvss31Tests(unittest.TestCase):
    def test_known_base_vectors_match_the_official_calculator(self) -> None:
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N": 8.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
        }
        for vector, expected in cases.items():
            with self.subTest(vector=vector):
                self.assertAlmostEqual(score_v31(vector).score, expected)

    def test_no_impact_scores_zero(self) -> None:
        self.assertEqual(
            score_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").score, 0.0
        )

    def test_rejects_a_wrong_version(self) -> None:
        with self.assertRaises(CvssError):
            score_v31("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")

    def test_environmental_requirements_change_the_score(self) -> None:
        # Official FIRST calculator values; a stale base score here would mean
        # CR/IR/AR are computed and then silently discarded.
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/CR:H/IR:H/AR:H": 7.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/CR:H": 7.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/CR:L": 5.9,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N": 6.5,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N/IR:H": 5.3,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H": 10.0,
        }
        for vector, expected in cases.items():
            with self.subTest(vector=vector):
                self.assertAlmostEqual(score_v31(vector).score, expected)

    def test_threat_code_scale_still_applies(self) -> None:
        # Official FIRST calculator value for the temporal E:F case.
        self.assertAlmostEqual(
            score_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F").score, 9.6
        )
        self.assertAlmostEqual(
            score_v31(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/E:F/CR:H/IR:H/AR:H"
            ).score,
            7.3,
        )

    def test_severity_bands(self) -> None:
        self.assertEqual(severity_from_score(0.0), "none")
        self.assertEqual(severity_from_score(3.9), "low")
        self.assertEqual(severity_from_score(4.0), "medium")
        self.assertEqual(severity_from_score(6.9), "medium")
        self.assertEqual(severity_from_score(7.0), "high")
        self.assertEqual(severity_from_score(9.0), "critical")

    def test_v4_vector_derives_a_conservative_v31_vector(self) -> None:
        derived = derive_v31_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        )
        self.assertTrue(derived.startswith("CVSS:3.1/"))
        self.assertIn("S:U", derived)
        self.assertIn("C:H", derived)

    def test_finding_block_carries_both_versions_and_a_score_source(self) -> None:
        block = score_finding(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        )
        self.assertEqual(block["version"], "4.0")
        self.assertEqual(block["v3_1"]["score"], 9.8)
        self.assertIn(block["metrics"]["score_source"], {"cvss_library", "cvss_v3_1_fallback"})
        if block["metrics"]["score_source"] == "cvss_library":
            # Official FIRST v4.0 result. v4.0 and v3.1 legitimately disagree
            # across versions (9.3 vs 9.8 here); each score is its own spec's.
            self.assertEqual(block["score"], 9.3)
        else:
            # Fallback contract: the primary score is the exact v3.1 score and
            # score_source admits the substitution.
            self.assertEqual(block["score"], block["v3_1"]["score"])
            self.assertEqual(block["score"], 9.8)


class FusionTests(unittest.TestCase):
    def test_worked_example_one_reaches_the_gate_threshold(self) -> None:
        value = fusion.confidence(
            fusion.FusionInputs(
                evidence_tier="code_evidenced",
                precision_prior=0.82,
                reachability="public",
                sanitizer="none",
                model_assessment=0.80,
                tier="A",
            )
        )
        self.assertEqual(value, 0.71)

    def test_worked_example_two_is_capped(self) -> None:
        value = fusion.confidence(
            fusion.FusionInputs(
                evidence_tier="code_evidenced",
                precision_prior=0.55,
                reachability="internal",
                sanitizer="none",
                model_assessment=0.55,
                tier="A",
                llm_only=True,
            )
        )
        self.assertEqual(value, 0.54)

    def test_an_llm_only_finding_cannot_exceed_the_cap(self) -> None:
        value = fusion.confidence(
            fusion.FusionInputs(
                evidence_tier="code_evidenced",
                precision_prior=0.95,
                reachability="public",
                sanitizer="none",
                model_assessment=1.0,
                tier="A",
                llm_only=True,
            )
        )
        self.assertLessEqual(value, fusion.LLM_ONLY_CAP)

    def test_tier_c_caps_confidence(self) -> None:
        value = fusion.confidence(
            fusion.FusionInputs(
                evidence_tier="tool_corroborated",
                precision_prior=0.82,
                reachability="public",
                sanitizer="none",
                tier="C",
            )
        )
        self.assertLessEqual(value, 0.55)

    def test_precision_prior_is_clamped(self) -> None:
        low = fusion.confidence(fusion.FusionInputs(precision_prior=0.0))
        high = fusion.confidence(fusion.FusionInputs(precision_prior=5.0))
        self.assertLess(low, high)


class RubricTests(unittest.TestCase):
    def test_priority_is_clamped(self) -> None:
        self.assertEqual(rubric.priority_score(10.0, asset=1.3, data=1.25, exposure=1.25), 10.0)
        self.assertEqual(rubric.priority_score(0.0), 0.0)

    def test_data_multiplier_uses_the_strongest_class(self) -> None:
        value, source = rubric.data_multiplier(["internal", "regulated", "public"])
        self.assertEqual(source, "regulated")
        self.assertEqual(value, 1.25)

    def test_severity_floors_never_demote(self) -> None:
        severity, anchor = rubric.escalate("low", ["critical"])
        self.assertEqual(severity, "critical")
        self.assertEqual(anchor, rubric.RUBRIC_ANCHORS["critical"])

    def test_at_most_caps_a_tier(self) -> None:
        self.assertEqual(rubric.at_most("critical", "high"), "high")
        self.assertEqual(rubric.at_most("medium", "high"), "medium")


class DedupTests(unittest.TestCase):
    def test_fingerprint_ignores_line_numbers(self) -> None:
        left = dedup.fingerprint(
            dedup.FingerprintInputs("MAP-001", "app.py", "cursor.execute", "http_parameter", "MAP-001")
        )
        right = dedup.fingerprint(
            dedup.FingerprintInputs("MAP-001", "app.py", "cursor.execute", "http_parameter", "MAP-001")
        )
        self.assertEqual(left, right)
        self.assertEqual(len(left), 64)

    def test_different_category_does_not_merge(self) -> None:
        sql = dedup.fingerprint(
            dedup.FingerprintInputs("MAP-001", "app.py", "cursor.execute", "http_parameter", "MAP-001")
        )
        command = dedup.fingerprint(
            dedup.FingerprintInputs("MAP-002", "app.py", "cursor.execute", "http_parameter", "MAP-002")
        )
        self.assertNotEqual(sql, command)

    def test_source_category_is_inferred_from_the_snippet(self) -> None:
        self.assertEqual(dedup.infer_source_category('x = request.args.get("a")'), "http_parameter")
        self.assertEqual(dedup.infer_source_category('x = os.environ["A"]'), "env")

    def test_declared_sink_wins(self) -> None:
        self.assertEqual(
            dedup.infer_sink('cursor.execute("x")', ["cursor.execute"]),
            "cursor.execute",
        )

    def test_severity_gap(self) -> None:
        self.assertEqual(dedup.severity_gap("critical", "high"), 1)
        self.assertEqual(dedup.severity_gap("critical", "low"), 3)


class QueueTests(unittest.TestCase):
    def test_admission_rules(self) -> None:
        self.assertEqual(
            triage.assess_queue(
                severity="critical",
                confidence=0.9,
                reachable="public",
                report_min="low",
                gate_min_confidence=0.7,
            ),
            "do_now",
        )
        self.assertEqual(
            triage.assess_queue(
                severity="critical",
                confidence=0.5,
                reachable="public",
                report_min="low",
                gate_min_confidence=0.7,
            ),
            "backlog",
        )
        self.assertEqual(
            triage.assess_queue(
                severity="high",
                confidence=0.9,
                reachable="internal",
                report_min="low",
                gate_min_confidence=0.7,
            ),
            "do_next",
        )
        self.assertEqual(
            triage.assess_queue(
                severity="low",
                confidence=0.9,
                reachable="unknown",
                report_min="low",
                gate_min_confidence=0.7,
            ),
            "plan",
        )


if __name__ == "__main__":
    unittest.main()
