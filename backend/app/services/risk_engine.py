"""VulnPilot Risk Prioritisation Engine.

A pure Python module for calculating evidence-based risk scores and qualitative
risk levels for security findings based on four core dimensions:
- Severity (weight: 0.40)
- Exploitability (weight: 0.25)
- Exposure (weight: 0.15)
- Business Impact (weight: 0.20)

This module has zero dependencies on FastAPI, SQLAlchemy, or external libraries.
"""

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Vulnerability severity tier."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Exploitability(str, Enum):
    """Ease or likelihood of vulnerability exploitation."""
    DIFFICULT = "DIFFICULT"
    MODERATE = "MODERATE"
    EASY = "EASY"


class Exposure(str, Enum):
    """Network accessibility of the affected component."""
    ISOLATED = "ISOLATED"
    INTERNAL = "INTERNAL"
    INTERNET_FACING = "INTERNET_FACING"


class BusinessImpact(str, Enum):
    """Potential business disruption or financial/operational consequence."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskLevel(str, Enum):
    """Categorical risk classification tier."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AssessmentStatus(str, Enum):
    """Status indicating whether all required factors were provided."""
    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"


# Factor weights defining the relative importance of each dimension
WEIGHTS: Dict[str, float] = {
    "severity": 0.40,
    "exploitability": 0.25,
    "exposure": 0.15,
    "business_impact": 0.20,
}

# Numerical score mapping for each factor tier
SEVERITY_SCORES: Dict[str, int] = {
    Severity.LOW.value: 2,
    Severity.MEDIUM.value: 5,
    Severity.HIGH.value: 8,
    Severity.CRITICAL.value: 10,
}

EXPLOITABILITY_SCORES: Dict[str, int] = {
    Exploitability.DIFFICULT.value: 2,
    Exploitability.MODERATE.value: 5,
    Exploitability.EASY.value: 8,
}

EXPOSURE_SCORES: Dict[str, int] = {
    Exposure.ISOLATED.value: 1,
    Exposure.INTERNAL.value: 4,
    Exposure.INTERNET_FACING.value: 10,
}

BUSINESS_IMPACT_SCORES: Dict[str, int] = {
    BusinessImpact.LOW.value: 2,
    BusinessImpact.MEDIUM.value: 5,
    BusinessImpact.HIGH.value: 8,
    BusinessImpact.CRITICAL.value: 10,
}


@dataclass(frozen=True)
class RiskAssessment:
    """The result of evaluating risk for a security finding."""

    status: str
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    missing_factors: List[str] = field(default_factory=list)
    factor_scores: Dict[str, int] = field(default_factory=dict)

    def is_complete(self) -> bool:
        """Helper to quickly check if the assessment completed successfully."""
        return self.status == AssessmentStatus.COMPLETE.value


def determine_risk_level(score: float) -> str:
    """Map a numerical risk score (0 to 10) to a qualitative RiskLevel tier.

    Thresholds:
    - 0 to 2.99: LOW
    - 3 to 4.99: MEDIUM
    - 5 to 7.49: HIGH
    - 7.5 to 10: CRITICAL

    Raises:
        TypeError: If score is not an int or float, or is a boolean.
        ValueError: If score is not finite (NaN, +inf, -inf) or outside [0, 10].
    """
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise TypeError(f"Risk score must be a number, got {type(score).__name__}")

    if not math.isfinite(score):
        raise ValueError(f"Risk score must be a finite number, got {score}")

    if score < 0.0 or score > 10.0:
        raise ValueError(f"Risk score must be between 0 and 10, got {score}")

    if score < 3.0:
        return RiskLevel.LOW.value
    elif score < 5.0:
        return RiskLevel.MEDIUM.value
    elif score < 7.5:
        return RiskLevel.HIGH.value
    else:
        return RiskLevel.CRITICAL.value


def _normalize_factor(
    factor_name: str,
    value: Any,
    allowed_scores: Dict[str, int],
) -> tuple[Optional[int], bool]:
    """Validate and resolve a single factor value.

    Returns:
        (score, is_missing): score is the integer weight if valid, or None.
                             is_missing is True if the factor was omitted or unknown.

    Raises:
        ValueError: If a non-empty value was provided that is not supported.
    """
    if value is None:
        return None, True

    if isinstance(value, Enum):
        clean_value = str(value.value).strip().upper()
    elif isinstance(value, str):
        clean_value = value.strip().upper()
    else:
        raise ValueError(
            f"Unsupported type for '{factor_name}': expected string or Enum, got {type(value).__name__}."
        )

    # Empty string or explicit "UNKNOWN" indicates missing information
    if not clean_value or clean_value == "UNKNOWN":
        return None, True

    if clean_value not in allowed_scores:
        valid_options = ", ".join(sorted(allowed_scores.keys()))
        raise ValueError(
            f"Unsupported value '{value}' for '{factor_name}'. Supported values are: {valid_options}."
        )

    return allowed_scores[clean_value], False


def calculate_risk(
    severity: Optional[str | Severity] = None,
    exploitability: Optional[str | Exploitability] = None,
    exposure: Optional[str | Exposure] = None,
    business_impact: Optional[str | BusinessImpact] = None,
) -> RiskAssessment:
    """Calculate the prioritised risk score and risk level for a security finding.

    Formula:
        risk_score = (severity * 0.40) + (exploitability * 0.25)
                     + (exposure * 0.15) + (business_impact * 0.20)
        Rounded to two decimal places.

    If any factor is missing or unknown, an INCOMPLETE assessment is returned
    with risk_score=None, risk_level=None, and missing_factors populated.

    Raises:
        ValueError: If an unsupported factor value or invalid type is passed.
    """
    factors_to_check = [
        ("severity", severity, SEVERITY_SCORES),
        ("exploitability", exploitability, EXPLOITABILITY_SCORES),
        ("exposure", exposure, EXPOSURE_SCORES),
        ("business_impact", business_impact, BUSINESS_IMPACT_SCORES),
    ]

    missing_factors: List[str] = []
    factor_scores: Dict[str, int] = {}

    for name, val, allowed in factors_to_check:
        score, is_missing = _normalize_factor(name, val, allowed)
        if is_missing:
            missing_factors.append(name)
        else:
            factor_scores[name] = score  # type: ignore[assignment]

    # If any factor is missing or unknown, do not guess or default to zero
    if missing_factors:
        return RiskAssessment(
            status=AssessmentStatus.INCOMPLETE.value,
            risk_score=None,
            risk_level=None,
            missing_factors=missing_factors,
            factor_scores=factor_scores,
        )

    # Calculate weighted composite score
    raw_score = (
        (factor_scores["severity"] * WEIGHTS["severity"])
        + (factor_scores["exploitability"] * WEIGHTS["exploitability"])
        + (factor_scores["exposure"] * WEIGHTS["exposure"])
        + (factor_scores["business_impact"] * WEIGHTS["business_impact"])
    )

    final_score = round(raw_score, 2)
    risk_level = determine_risk_level(final_score)

    return RiskAssessment(
        status=AssessmentStatus.COMPLETE.value,
        risk_score=final_score,
        risk_level=risk_level,
        missing_factors=[],
        factor_scores=factor_scores,
    )
