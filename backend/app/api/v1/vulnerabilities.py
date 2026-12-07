
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models import Vulnerability, Finding, Scan


router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerabilities"],
)



@router.get(
    "",
    summary="List vulnerabilities",
    description="Returns persistent vulnerabilities tracked across scans, prioritised by risk.",
)
def get_vulnerabilities(
    repository_id: int | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
):
    query = select(Vulnerability)

    if repository_id is not None:
        query = query.where(
            Vulnerability.repository_id == repository_id
        )

    if status is not None:
        query = query.where(
            Vulnerability.status == status.upper()
        )

    vulnerabilities = db.scalars(query).all()

    vulnerability_ids = [
        vulnerability.id for vulnerability in vulnerabilities
    ]

    latest_findings = {}

    if vulnerability_ids:
        findings_query = (
            select(Finding, Scan)
            .join(Scan, Finding.scan_id == Scan.id)
            .where(
                Finding.vulnerability_id.in_(vulnerability_ids),
                Scan.status == "COMPLETED",
            )
            .order_by(
                Scan.started_at.desc(),
                Scan.id.desc(),
                Finding.id.desc(),
            )
        )

        results = db.execute(findings_query).all()

        for finding, scan in results:
            if finding.vulnerability_id not in latest_findings:
                latest_findings[finding.vulnerability_id] = (
                    finding,
                    scan,
                )

    response = []

    for vulnerability in vulnerabilities:
        latest = latest_findings.get(vulnerability.id)

        finding = latest[0] if latest else None
        scan = latest[1] if latest else None

        response.append({
            "id": vulnerability.id,
            "repository_id": vulnerability.repository_id,
            "title": vulnerability.title,
            "rule_id": vulnerability.rule_id,
            "status": vulnerability.status,
            "first_seen_at": vulnerability.first_seen_at,
            "last_seen_at": vulnerability.last_seen_at,
            "resolved_at": vulnerability.resolved_at,
            "last_verified_scan_id": vulnerability.last_verified_scan_id,

            "latest_finding_id": finding.id if finding else None,
            "latest_scan_id": scan.id if scan else None,
            "severity": finding.severity if finding else None,
            "exploitability": finding.exploitability if finding else None,
            "risk_score": finding.risk_score if finding else None,
            "risk_level": finding.risk_level if finding else None,
            "assessment_status": (
                finding.assessment_status if finding else None
            ),
        })

    response.sort(
    key=lambda item: (
        item["status"] != "OPEN",
        item["assessment_status"] != "COMPLETE",
        -(item["risk_score"] or 0),
        -item["id"],
    )
)

    return response
   
@router.get(
    "/summary",
    summary="Get vulnerability summary",
    description="Returns summary metrics for tracked vulnerabilities.",
)
def get_vulnerability_summary(
    repository_id: int | None = None,
    db: Session = Depends(get_db),
):
    vulnerabilities = get_vulnerabilities(
        repository_id=repository_id,
        db=db,
    )

    open_vulnerabilities = [
        item for item in vulnerabilities
        if item["status"] == "OPEN"
    ]

    return {
        "total": len(vulnerabilities),
        "open": len(open_vulnerabilities),
        "verified_resolved": sum(
            1 for item in vulnerabilities
            if item["status"] == "VERIFIED_RESOLVED"
        ),
        "critical": sum(
            1 for item in open_vulnerabilities
            if item["risk_level"] == "CRITICAL"
        ),
        "high": sum(
            1 for item in open_vulnerabilities
            if item["risk_level"] == "HIGH"
        ),
                "medium": sum(
            1 for item in open_vulnerabilities
            if item["risk_level"] == "MEDIUM"
        ),
        "low": sum(
            1 for item in open_vulnerabilities
            if item["risk_level"] == "LOW"
        ),
    }

@router.get(
    "/{vulnerability_id}",
    summary="Get vulnerability details",
    description="Returns a persistent vulnerability with its historical findings and scan details.",
)
def get_vulnerability_details(
    vulnerability_id: int,
    db: Session = Depends(get_db),
):
    vulnerability = db.get(Vulnerability, vulnerability_id)

    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found.",
        )

    query = (
        select(Finding, Scan)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Finding.vulnerability_id == vulnerability_id)
        .order_by(Scan.started_at.desc())
    )

    results = db.execute(query).all()

    return {
        "id": vulnerability.id,
        "repository_id": vulnerability.repository_id,
        "title": vulnerability.title,
        "rule_id": vulnerability.rule_id,
        "status": vulnerability.status,
        "identity_key": vulnerability.identity_key,
        "first_seen_at": vulnerability.first_seen_at,
        "last_seen_at": vulnerability.last_seen_at,
        "resolved_at": vulnerability.resolved_at,
        "last_verified_scan_id": vulnerability.last_verified_scan_id,
        "findings": [
            {
                "id": finding.id,
                "scan_id": scan.id,
                "scan_status": scan.status,
                "scanner_name": scan.scanner_name,
                "scan_started_at": scan.started_at,
                "scan_completed_at": scan.completed_at,
                "title": finding.title,
                "severity": finding.severity,
                "file_path": finding.file_path,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "code_snippet": finding.code_snippet,
                "message": finding.message,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "exploitability": finding.exploitability,
                "risk_score": finding.risk_score,
                "risk_level": finding.risk_level,
                "assessment_status": finding.assessment_status,
                "status": finding.status,
            }
            for finding, scan in results
        ],
    }
