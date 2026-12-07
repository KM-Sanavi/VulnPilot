
from typing import Literal

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import Finding, Repository, Scan
from app.services.risk_engine import calculate_risk


router = APIRouter(prefix="/findings", tags=["Findings"])


@router.patch(
    "/{finding_id}/exploitability",
    summary="Assess finding exploitability",
    description="Updates exploitability and recalculates the finding's risk assessment.",
)
def update_finding_exploitability(
    finding_id: int,
    exploitability: Literal["DIFFICULT", "MODERATE", "EASY"] = Body(
        embed=True
    ),
    db: Session = Depends(get_db),
):
    finding = db.get(Finding, finding_id)

    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )

    scan = db.get(Scan, finding.scan_id)

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding scan not found.",
        )

    repository = db.get(Repository, scan.repository_id)

    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding repository not found.",
        )

    assessment = calculate_risk(
        severity=finding.severity,
        exploitability=exploitability,
        exposure=repository.exposure,
        business_impact=repository.business_impact,
    )

    finding.exploitability = exploitability
    finding.risk_score = assessment.risk_score
    finding.risk_level = assessment.risk_level
    finding.assessment_status = assessment.status
    finding.missing_factors = assessment.missing_factors
    finding.factor_scores = assessment.factor_scores

    try:
        db.commit()
        db.refresh(finding)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to save finding risk assessment.",
        )

    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "exploitability": finding.exploitability,
        "risk_score": finding.risk_score,
        "risk_level": finding.risk_level,
        "assessment_status": finding.assessment_status,
        "missing_factors": finding.missing_factors,
        "factor_scores": finding.factor_scores,
    }
