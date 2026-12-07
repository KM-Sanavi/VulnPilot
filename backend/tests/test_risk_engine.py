
"""Unit tests for the VulnPilot Risk Prioritisation Engine."""

import sys
from pathlib import Path
import unittest

# Ensure 'backend' directory is in Python's import search path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.risk_engine import (
    AssessmentStatus,
    BusinessImpact,
    Exploitability,
    Exposure,
    RiskAssessment,
    RiskLevel,
    Severity,
    calculate_risk,
    determine_risk_level,
)


class TestRiskEngine(unittest.TestCase):
    """Test suite verifying score calculations, risk tiers, and error handling."""

    # 1. Normal Calculations and Score Accuracy

    def test_minimum_possible_score(self):
        """All lowest factors should yield 1.85 and LOW risk level."""
        # Severity: LOW (2) * 0.40 = 0.80
        # Exploitability: DIFFICULT (2) * 0.25 = 0.50
        # Exposure: ISOLATED (1) * 0.15 = 0.15
        # Business impact: LOW (2) * 0.20 = 0.40
        # Total = 1.85

        assessment = calculate_risk(
            severity="LOW",
            exploitability="DIFFICULT",
            exposure="ISOLATED",
            business_impact="LOW",
        )

        self.assertEqual(assessment.status, AssessmentStatus.COMPLETE.value)
        self.assertTrue(assessment.is_complete())
        self.assertEqual(assessment.risk_score, 1.85)
        self.assertEqual(assessment.risk_level, RiskLevel.LOW.value)
        self.assertEqual(assessment.missing_factors, [])
        self.assertEqual(
            assessment.factor_scores,
            {
                "severity": 2,
                "exploitability": 2,
                "exposure": 1,
                "business_impact": 2,
            },
        )

    def test_maximum_possible_score(self):
        """Maximum supported factors should yield 9.50 and CRITICAL risk level."""

        # Severity: CRITICAL (10) * 0.40 = 4.00
        # Exploitability: EASY (8) * 0.25 = 2.00
        # Exposure: INTERNET_FACING (10) * 0.15 = 1.50
        # Business impact: CRITICAL (10) * 0.20 = 2.00
        # Total = 9.50

        assessment = calculate_risk(
            severity="CRITICAL",
            exploitability="EASY",
            exposure="INTERNET_FACING",
            business_impact="CRITICAL",
        )

        self.assertEqual(assessment.status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(assessment.risk_score, 9.50)
        self.assertEqual(assessment.risk_level, RiskLevel.CRITICAL.value)

    def test_intermediate_calculated_score(self):
        """Mixed factor inputs calculate correct score rounded to 2 decimal places."""
        # Severity: HIGH (8) * 0.40 = 3.20
        # Exploitability: MODERATE (5) * 0.25 = 1.25
        # Exposure: INTERNAL (4) * 0.15 = 0.60
        # Business impact: MEDIUM (5) * 0.20 = 1.00
        # Total = 6.05

        assessment = calculate_risk(
            severity="HIGH",
            exploitability="MODERATE",
            exposure="INTERNAL",
            business_impact="MEDIUM",
        )

        self.assertEqual(assessment.status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(assessment.risk_score, 6.05)
        self.assertEqual(assessment.risk_level, RiskLevel.HIGH.value)

    # 2. All Four Risk Levels

    def test_all_four_risk_levels(self):
        # LOW (score < 3.0)
        res_low = calculate_risk("LOW", "DIFFICULT", "ISOLATED", "LOW")
        self.assertEqual(res_low.risk_level, "LOW")

        # MEDIUM (3.0 <= score < 5.0)
        # Severity: MEDIUM (5) * 0.40 = 2.00
        # Exploitability: DIFFICULT (2) * 0.25 = 0.50
        # Exposure: INTERNAL (4) * 0.15 = 0.60
        # Business impact: LOW (2) * 0.20 = 0.40
        # Total = 3.50

        res_med = calculate_risk("MEDIUM", "DIFFICULT", "INTERNAL", "LOW")
        self.assertEqual(res_med.risk_score, 3.50)
        self.assertEqual(res_med.risk_level, "MEDIUM")

        # HIGH (5.0 <= score < 7.5)
        # Severity: HIGH (8) * 0.40 = 3.20
        # Exploitability: MODERATE (5) * 0.25 = 1.25
        # Exposure: INTERNAL (4) * 0.15 = 0.60
        # Business impact: MEDIUM (5) * 0.20 = 1.00
        # Total = 6.05

        res_high = calculate_risk("HIGH", "MODERATE", "INTERNAL", "MEDIUM")
        self.assertEqual(res_high.risk_score, 6.05)
        self.assertEqual(res_high.risk_level, "HIGH")

        # CRITICAL (score >= 7.5)
        # Severity: CRITICAL (10) * 0.40 = 4.00
        # Exploitability: EASY (8) * 0.25 = 2.00
        # Exposure: INTERNET_FACING (10) * 0.15 = 1.50
        # Business impact: HIGH (8) * 0.20 = 1.60
        # Total = 9.10

        res_crit = calculate_risk(
            "CRITICAL", "EASY", "INTERNET_FACING", "HIGH"
        )
        self.assertEqual(res_crit.risk_score, 9.10)
        self.assertEqual(res_crit.risk_level, "CRITICAL")

    # 3. Boundary Thresholds for determine_risk_level

    def test_risk_level_threshold_boundaries(self):
        self.assertEqual(determine_risk_level(0.0), "LOW")
        self.assertEqual(determine_risk_level(2.99), "LOW")
        self.assertEqual(determine_risk_level(3.0), "MEDIUM")
        self.assertEqual(determine_risk_level(4.99), "MEDIUM")
        self.assertEqual(determine_risk_level(5.0), "HIGH")
        self.assertEqual(determine_risk_level(7.49), "HIGH")
        self.assertEqual(determine_risk_level(7.5), "CRITICAL")
        self.assertEqual(determine_risk_level(10.0), "CRITICAL")

        with self.assertRaises(ValueError):
            determine_risk_level(-0.01)

        with self.assertRaises(ValueError):
            determine_risk_level(10.01)

    def test_determine_risk_level_non_finite_values(self):
        """Non-finite values (NaN, +inf, -inf) must raise ValueError."""

        with self.assertRaises(ValueError) as ctx:
            determine_risk_level(float("nan"))
        self.assertIn("finite number", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            determine_risk_level(float("inf"))
        self.assertIn("finite number", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            determine_risk_level(float("-inf"))
        self.assertIn("finite number", str(ctx.exception))

    def test_determine_risk_level_invalid_types(self):
        """Invalid types (strings, None, booleans, collections) must raise TypeError."""

        for invalid_val in ["5.0", None, True, False, [5.0], {"score": 5.0}]:
            with self.subTest(invalid_val=invalid_val):
                with self.assertRaises(TypeError) as ctx:
                    determine_risk_level(invalid_val)  # type: ignore[arg-type]
                self.assertIn("must be a number", str(ctx.exception))

    # 4. Unknown Information & Missing Factors

    def test_missing_single_factor_returns_incomplete(self):
        """Missing one factor returns status INCOMPLETE without risk score."""

        assessment = calculate_risk(
            severity="HIGH",
            exploitability="EASY",
            exposure=None,
            business_impact="CRITICAL",
        )

        self.assertEqual(assessment.status, AssessmentStatus.INCOMPLETE.value)
        self.assertFalse(assessment.is_complete())
        self.assertIsNone(assessment.risk_score)
        self.assertIsNone(assessment.risk_level)
        self.assertEqual(assessment.missing_factors, ["exposure"])

        # Partial factor scores can still be inspected
        self.assertEqual(
            assessment.factor_scores,
            {"severity": 8, "exploitability": 8, "business_impact": 10},
        )

    def test_explicit_unknown_string_treated_as_missing(self):
        """Passing 'UNKNOWN' or empty string marks factor as missing."""

        assessment = calculate_risk(
            severity="UNKNOWN",
            exploitability="EASY",
            exposure="INTERNET_FACING",
            business_impact="",
        )

        self.assertEqual(assessment.status, AssessmentStatus.INCOMPLETE.value)
        self.assertIsNone(assessment.risk_score)
        self.assertIsNone(assessment.risk_level)
        self.assertEqual(
            assessment.missing_factors,
            ["severity", "business_impact"],
        )

    def test_all_factors_missing_default(self):
        """Invoking calculate_risk with no arguments lists all 4 missing factors."""

        assessment = calculate_risk()

        self.assertEqual(assessment.status, AssessmentStatus.INCOMPLETE.value)
        self.assertIsNone(assessment.risk_score)
        self.assertIsNone(assessment.risk_level)
        self.assertEqual(
            assessment.missing_factors,
            ["severity", "exploitability", "exposure", "business_impact"],
        )

    # 5. Input Validation and Unsupported Values

    def test_unsupported_factor_values_raise_value_error(self):
        """Invalid or unrecognized values must be rejected with ValueError."""

        with self.assertRaises(ValueError) as ctx:
            calculate_risk(
                severity="SUPER_CRITICAL",
                exploitability="EASY",
                exposure="INTERNAL",
                business_impact="LOW",
            )
        self.assertIn(
            "Unsupported value 'SUPER_CRITICAL' for 'severity'",
            str(ctx.exception),
        )

        with self.assertRaises(ValueError) as ctx:
            calculate_risk(
                severity="HIGH",
                exploitability="TRIVIAL",
                exposure="INTERNAL",
                business_impact="LOW",
            )
        self.assertIn(
            "Unsupported value 'TRIVIAL' for 'exploitability'",
            str(ctx.exception),
        )

        with self.assertRaises(ValueError) as ctx:
            calculate_risk(
                severity="HIGH",
                exploitability="EASY",
                exposure="DMZ",
                business_impact="LOW",
            )
        self.assertIn(
            "Unsupported value 'DMZ' for 'exposure'",
            str(ctx.exception),
        )

        with self.assertRaises(ValueError) as ctx:
            calculate_risk(
                severity="HIGH",
                exploitability="EASY",
                exposure="INTERNAL",
                business_impact="CATASTROPHIC",
            )
        self.assertIn(
            "Unsupported value 'CATASTROPHIC' for 'business_impact'",
            str(ctx.exception),
        )

    def test_invalid_types_raise_value_error(self):
        """Non-string/non-Enum values (e.g. numbers or lists) raise ValueError."""

        with self.assertRaises(ValueError) as ctx:
            calculate_risk(
                severity=10,
                exploitability="EASY",
                exposure="INTERNAL",
                business_impact="LOW",
            )
        self.assertIn("Unsupported type for 'severity'", str(ctx.exception))

    # 6. Enum and Case-Insensitive Inputs

    def test_enum_and_case_insensitive_handling(self):
        """Module accepts Python Enums and lowercase/whitespace-padded strings."""

        assessment = calculate_risk(
            severity=Severity.CRITICAL,
            exploitability=" easy ",
            exposure="internet_facing",
            business_impact=BusinessImpact.HIGH,
        )

        self.assertEqual(assessment.status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(assessment.risk_score, 9.10)
        self.assertEqual(assessment.risk_level, RiskLevel.CRITICAL.value)


if __name__ == "__main__":
    unittest.main()
