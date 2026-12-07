from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.path_validation import (
    PathNotAllowedError,
    PathNotDirectoryError,
    PathNotFoundError,
    PathValidationError,
    validate_repository_path,
)
from app.models import Finding, Repository, Scan
from app.schemas import (
    RepositoryCreate,
    RepositoryResponse,
    RepositoryRiskContextUpdate,
)
from app.services.risk_engine import calculate_risk

router = APIRouter(
    prefix="/repositories",
    tags=["Repositories"],
)


@router.post(
    "",
    response_model=RepositoryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new repository",
    description="Registers an authorized software repository target by its local directory path.",
)
def create_repository(
    repository_in: RepositoryCreate,
    db: Session = Depends(get_db),
) -> Repository:
    """Create a new repository record if the local path is valid, permitted, and unique."""

    try:
        print("DEBUG REPOSITORY PATH:", repr(repository_in.local_path))
        canonical_path = validate_repository_path(repository_in.local_path)
        canonical_path_str = str(canonical_path)
    except PathNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except PathNotDirectoryError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except PathNotAllowedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        )
    except PathValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    statement = select(Repository).where(
        Repository.local_path == canonical_path_str
    )
    existing_repo = db.scalars(statement).first()

    if existing_repo:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A repository with this local path already exists.",
        )

    db_repository = Repository(
        name=repository_in.name,
        local_path=canonical_path_str,
        description=repository_in.description,
    )

    try:
        db.add(db_repository)
        db.commit()
        db.refresh(db_repository)
        return db_repository
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A repository with this local path already exists.",
        )


@router.get(
    "",
    response_model=list[RepositoryResponse],
    summary="List all repositories",
    description="Retrieves all registered software repositories, ordered by repository ID.",
)
def list_repositories(
    db: Session = Depends(get_db),
) -> list[Repository]:
    """Retrieve all registered repositories ordered by id."""

    statement = select(Repository).order_by(Repository.id)
    repositories = list(db.scalars(statement).all())
    return repositories


@router.patch(
    "/{repository_id}/risk-context",
    response_model=RepositoryResponse,
    summary="Update repository risk context",
    description="Updates the network exposure and business impact of a repository.",
)
def update_repository_risk_context(
    repository_id: int,
    context_in: RepositoryRiskContextUpdate,
    db: Session = Depends(get_db),
) -> Repository:
    """Update the risk context used by the finding risk assessment engine."""

    repository = db.get(Repository, repository_id)

    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found.",
        )

    update_data = context_in.model_dump(exclude_unset=True)

    try:
        for field, value in update_data.items():
            setattr(repository, field, value)

        statement = (
            select(Finding)
            .join(Scan, Finding.scan_id == Scan.id)
            .where(Scan.repository_id == repository.id)
        )
        findings = db.scalars(statement).all()

        for finding in findings:
            assessment = calculate_risk(
                severity=finding.severity,
                exploitability=finding.exploitability,
                exposure=repository.exposure,
                business_impact=repository.business_impact,
            )
            finding.risk_score = assessment.risk_score
            finding.risk_level = assessment.risk_level
            finding.assessment_status = assessment.status
            finding.missing_factors = assessment.missing_factors
            finding.factor_scores = assessment.factor_scores

        db.commit()
        db.refresh(repository)
        return repository
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to update repository risk context.",
        )
