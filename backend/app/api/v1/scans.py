
import logging
import time
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models import Finding, Repository, Scan, Vulnerability
from app.services.scanner import run_semgrep, ScannerError
from app.services.trivy_scanner import run_trivy, TrivyScannerError
from app.services.risk_engine import calculate_risk


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/repositories", tags=["Scans"])


class OutOfBoundsFindingError(Exception):
    """Raised when a scanner finding is located outside the repository root."""


def enum_value(value: Any) -> Any:
    """Convert an Enum value to its underlying value for database storage."""
    return value.value if hasattr(value, "value") else value

def assess_cvss_exploitability(cvss: Optional[dict]) -> Optional[str]:
    """Estimate exploitability from CVSS 3.1 attack metrics."""

    if not isinstance(cvss, dict):
        return None

    vector = (
        cvss.get("nvd", {}).get("V3Vector")
        or cvss.get("ghsa", {}).get("V3Vector")
        or cvss.get("redhat", {}).get("V3Vector")
    )

    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        return None

    metrics = {}

    for item in vector.split("/")[1:]:
        if ":" not in item:
            return None
        key, value = item.split(":", 1)
        metrics[key] = value

    required = {"AV", "AC", "PR", "UI"}
    if not required.issubset(metrics):
        return None

    av = metrics["AV"]
    ac = metrics["AC"]
    pr = metrics["PR"]
    ui = metrics["UI"]

    # Directly network-accessible with minimal exploitation barriers.
    if av == "N" and ac == "L" and pr == "N" and ui == "N":
        return "EASY"

    # Local or physical access, or high attack complexity.
    if av in {"L", "P"} or ac == "H":
        return "DIFFICULT"

    # Other supported combinations require some additional conditions.
    if av in {"N", "A"} and ac in {"L", "H"}:
        return "MODERATE"

    return None



def clean_placeholder(value: Any) -> Optional[str]:
    """Return sanitized string or None if it is empty or a placeholder."""
    if value is None:
        return None

    val_str = str(value).strip()

    if not val_str:
        return None

    if val_str.lower() in {"requires login", "none", "null"}:
        return None

    return val_str


def resolve_relative_path(raw_path: str, repo_path: Path) -> str:
    """Resolve a finding path and ensure it resides within the repository."""

    if not raw_path or not str(raw_path).strip():
        raise OutOfBoundsFindingError("Finding file path cannot be empty.")

    canonical_repo = repo_path.resolve()
    candidate = Path(str(raw_path).strip())

    if candidate.is_absolute():
        canonical_candidate = candidate.resolve()
    else:
        canonical_candidate = (canonical_repo / candidate).resolve()

    try:
        if not canonical_candidate.is_relative_to(canonical_repo):
            raise OutOfBoundsFindingError(
                f"Finding file path '{canonical_candidate.name}' "
                "resides outside the repository boundary."
            )

        rel_path = canonical_candidate.relative_to(canonical_repo)
        posix_rel = rel_path.as_posix()

        if posix_rel in {".", ""}:
            raise OutOfBoundsFindingError(
                "Finding file path cannot be the repository root directory itself."
            )

    except ValueError as exc:
        raise OutOfBoundsFindingError(
            f"Finding file path '{canonical_candidate.name}' "
            "resides outside the repository boundary."
        ) from exc

    return posix_rel


def extract_code_snippet(
    repo_path: Path,
    relative_file_path: str,
    start_line: int,
    end_line: int,
    max_lines: int = 10,
    max_chars: int = 2000,
) -> Optional[str]:
    """Safely extract source code lines from a validated repository file."""

    if not relative_file_path or not str(relative_file_path).strip():
        return None

    try:
        canonical_repo = repo_path.resolve()
        candidate = (
            canonical_repo / str(relative_file_path).strip()
        ).resolve()

        if not candidate.is_relative_to(canonical_repo) or candidate == canonical_repo:
            return None

        if not candidate.is_file():
            return None

        if start_line < 1:
            start_line = 1

        if end_line < start_line:
            end_line = start_line

        if (end_line - start_line + 1) > max_lines:
            end_line = start_line + max_lines - 1

        with open(candidate, "r", encoding="utf-8", errors="replace") as f:
            extracted_lines = []

            for current_line_no, line_content in enumerate(f, start=1):
                if current_line_no > end_line:
                    break

                if current_line_no >= start_line:
                    extracted_lines.append(line_content)

            if not extracted_lines:
                return None

            snippet = "".join(extracted_lines).rstrip("\r\n")

            if not snippet.strip():
                return None

            if len(snippet) > max_chars:
                snippet = snippet[:max_chars].rstrip() + "\n..."

            return snippet

    except (OSError, UnicodeError, ValueError) as exc:
        logger.debug(
            "Could not extract code snippet for '%s': %s",
            relative_file_path,
            exc,
        )
        return None


def normalise_finding(
    result: dict,
    scan_id: int,
    repo_path: Optional[Path] = None,
    exposure: Optional[str] = None,
    business_impact: Optional[str] = None,
) -> Finding:
    """Convert a Semgrep result into a database Finding with risk assessment."""

    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    start = result.get("start") or {}
    end = result.get("end") or {}

    severity_map = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
    }

    raw_severity = str(extra.get("severity", "INFO")).upper()

    severity = severity_map.get(
        raw_severity,
        raw_severity
        if raw_severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        else "LOW",
    )

    rule_id = str(
        metadata.get("rule_id")
        or result.get("check_id")
        or "unknown"
    )

    message = str(extra.get("message") or "No description provided.")

    title = str(
        metadata.get("shortDescription")
        or metadata.get("message")
        or rule_id
    )

    if len(title) > 255:
        title = title[:252] + "..."

    cwe_value = metadata.get("cwe")

    if isinstance(cwe_value, list):
        cwe_value = ", ".join(str(item) for item in cwe_value)

    owasp_value = metadata.get("owasp")

    if isinstance(owasp_value, list):
        owasp_value = ", ".join(str(item) for item in owasp_value)

    raw_path = str(result.get("path") or "")

    if repo_path is not None:
        file_path = resolve_relative_path(raw_path, repo_path)
    else:
        file_path = raw_path.replace("\\", "/") or "unknown"

    start_line = int(start.get("line") or 1)
    end_line = int(end.get("line") or start_line)

    fingerprint = (
        clean_placeholder(extra.get("fingerprint"))
        or clean_placeholder(result.get("fingerprint"))
    )

    code_snippet = None

    if repo_path is not None and file_path and file_path != "unknown":
        code_snippet = extract_code_snippet(
            repo_path=repo_path,
            relative_file_path=file_path,
            start_line=start_line,
            end_line=end_line,
        )

    if not code_snippet:
        raw_code_snippet = extra.get("lines")
        code_snippet = clean_placeholder(raw_code_snippet)

        # Do not guess exploitability from scanner severity.
    exploitability = None

    assessment = calculate_risk(
        severity=severity,
        exploitability=exploitability,
        exposure=exposure,
        business_impact=business_impact,
    )

    assessment_status = enum_value(assessment.status)
    risk_level = enum_value(assessment.risk_level)

    return Finding(
        scan_id=scan_id,
        rule_id=rule_id[:512],
        scanner_fingerprint=fingerprint[:512] if fingerprint else None,
        title=title,
        severity=severity,
        file_path=file_path[:1024],
        start_line=start_line,
        end_line=end_line,
        code_snippet=code_snippet,
        message=message,
        cwe=str(cwe_value)[:255] if cwe_value else None,
        owasp=str(owasp_value)[:255] if owasp_value else None,
        exploitability=exploitability,
        risk_score=assessment.risk_score,
        risk_level=risk_level,
        assessment_status=assessment_status,
        missing_factors=assessment.missing_factors,
        factor_scores=assessment.factor_scores,
    )

def normalise_trivy_finding(
    vulnerability: dict,
    target: str,
    scan_id: int,
    repo_path: Path,
    exposure: Optional[str] = None,
    business_impact: Optional[str] = None,
) -> Finding:
    """Convert a Trivy vulnerability into a database Finding."""

    vulnerability_id = str(
        vulnerability.get("VulnerabilityID") or "UNKNOWN"
    )
    package_name = str(
        vulnerability.get("PkgName") or "unknown-package"
    )
    installed_version = str(
        vulnerability.get("InstalledVersion") or "unknown"
    )
    fixed_version = vulnerability.get("FixedVersion")

    severity_map = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNKNOWN": "LOW",
    }

    raw_severity = str(
        vulnerability.get("Severity") or "UNKNOWN"
    ).upper()

    severity = severity_map.get(raw_severity, "LOW")

    rule_id = f"trivy.{vulnerability_id}.{package_name}"

    identity_source = f"{target}|{vulnerability_id}|{package_name}"
    fingerprint = hashlib.sha256(
        identity_source.encode("utf-8")
    ).hexdigest()

    title = str(
        vulnerability.get("Title")
        or f"{vulnerability_id} in {package_name}"
    )
    title = title[:255]

    description = str(
        vulnerability.get("Description")
        or vulnerability.get("Title")
        or "Dependency vulnerability detected by Trivy."
    )

    message = (
        f"{description} "
        f"Package: {package_name}. "
        f"Installed version: {installed_version}."
    )

    if fixed_version:
        message += f" Fixed version: {fixed_version}."

    file_path = resolve_relative_path(target, repo_path)

    exploitability = assess_cvss_exploitability(
        vulnerability.get("CVSS")
    )

    assessment = calculate_risk(
        severity=severity,
        exploitability=exploitability,
        exposure=exposure,
        business_impact=business_impact,
    )

    return Finding(
        scan_id=scan_id,
        rule_id=rule_id[:512],
        scanner_fingerprint=fingerprint,
        title=title,
        severity=severity,
        file_path=file_path[:1024],
        start_line=1,
        end_line=1,
        code_snippet=None,
        message=message,
        cwe=None,
        owasp=None,
        exploitability=exploitability,
        risk_score=assessment.risk_score,
        risk_level=enum_value(assessment.risk_level),
        assessment_status=enum_value(assessment.status),
        missing_factors=assessment.missing_factors,
        factor_scores=assessment.factor_scores,
    )



def link_finding_to_vulnerability(
    db: Session,
    finding: Finding,
    repository_id: int,
) -> None:
    """Link scan evidence to its underlying repository vulnerability."""

    if finding.scanner_fingerprint:
        identity_key = f"{finding.rule_id}:{finding.scanner_fingerprint}"
    else:
        identity_key = (
            f"{finding.rule_id}:"
            f"{finding.file_path}:"
            f"{finding.start_line}"
        )

    vulnerability = db.scalar(
        select(Vulnerability).where(
            Vulnerability.repository_id == repository_id,
            Vulnerability.identity_key == identity_key,
        )
    )

    now = datetime.now(timezone.utc)

    if vulnerability is None:
        vulnerability = Vulnerability(
            repository_id=repository_id,
            identity_key=identity_key,
            rule_id=finding.rule_id,
            title=finding.title,
            status="OPEN",
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(vulnerability)
        db.flush()
    else:
        vulnerability.last_seen_at = now
        vulnerability.status = "OPEN"
        vulnerability.resolved_at = None

    finding.vulnerability = vulnerability


def mark_scan_failed(
    db: Session,
    scan_id: int,
    started: float,
    error_message: str,
) -> None:
    """Best-effort attempt to persist a failed scan status."""

    db.rollback()

    try:
        scan = db.get(Scan, scan_id)

        if scan is None:
            return

        scan.status = "FAILED"
        scan.error_message = error_message
        scan.completed_at = datetime.now(timezone.utc)
        scan.duration_seconds = round(time.monotonic() - started, 3)

        db.commit()

    except Exception:
        db.rollback()
        logger.exception(
            "Unable to persist failed scan status for scan %s",
            scan_id,
        )


@router.post(
    "/{repository_id}/scans",
    status_code=status.HTTP_201_CREATED,
    summary="Run a security scan",
)
def create_scan(
    repository_id: int,
    db: Session = Depends(get_db),
    scanner: str = "semgrep",
):
    scanner = scanner.strip().lower()

    if scanner not in {"semgrep", "trivy"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Unsupported scanner. Choose semgrep or trivy.",
        )
    repository = db.scalar(
        select(Repository).where(Repository.id == repository_id)
    )

    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found.",
        )

    if not repository.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository is not available for scanning.",
        )

    scan = Scan(
        repository_id=repository.id,
        status="RUNNING",
        scanner_name=scanner,
        started_at=datetime.now(timezone.utc),
    )

    try:
        db.add(scan)
        db.commit()
        db.refresh(scan)

    except Exception:
        db.rollback()
        logger.exception("Unable to create scan record.")

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to create scan record.",
        )

    scan_id = scan.id
    started = time.monotonic()
    repo_path = Path(repository.local_path)

    try:
        if scanner == "semgrep":
           scan_data = run_semgrep(repository.local_path)
        else:
           scan_data = run_trivy(repository.local_path)

        if not isinstance(scan_data, dict):
            raise ScannerError("Semgrep returned an invalid response.")

        if scanner == "semgrep":
              results = scan_data.get("results", [])
        else:
              results = scan_data.get("Results") or []

        if not isinstance(results, list):
            raise ScannerError(
                "Scanner returned an invalid results structure."
            )

               # Create one Finding record for every scanner result.
        if scanner == "semgrep":
            findings = [
                normalise_finding(
                    result=result,
                    scan_id=scan_id,
                    repo_path=repo_path,
                    exposure=repository.exposure,
                    business_impact=repository.business_impact,
                )
                for result in results
            ]

        else:
            findings = []

            for report in results:
                if not isinstance(report, dict):
                    raise TrivyScannerError(
                        "Trivy returned an invalid report."
                    )

                vulnerabilities = report.get("Vulnerabilities") or []

                if not isinstance(vulnerabilities, list):
                    raise TrivyScannerError(
                        "Trivy returned invalid vulnerability data."
                    )

                for vulnerability in vulnerabilities:
                    findings.append(
                        normalise_trivy_finding(
                            vulnerability=vulnerability,
                            target=report.get("Target") or "unknown",
                            scan_id=scan_id,
                            repo_path=repo_path,
                            exposure=repository.exposure,
                            business_impact=repository.business_impact,
                        )
                    )
        # Link each scan-specific finding to its persistent vulnerability.
        for finding in findings:
            link_finding_to_vulnerability(
                db=db,
                finding=finding,
                repository_id=repository.id,
            )
        
        # Identify vulnerabilities detected in this successful scan.
        observed_vulnerability_ids = {
            finding.vulnerability.id
            for finding in findings
            if finding.vulnerability is not None
        }

        # Resolve previously open vulnerabilities absent from this scan.
        open_vulnerabilities = db.scalars(
    select(Vulnerability)
    .join(
        Finding,
        Finding.vulnerability_id == Vulnerability.id,
    )
    .join(
        Scan,
        Scan.id == Finding.scan_id,
    )
    .where(
        Vulnerability.repository_id == repository.id,
        Vulnerability.status == "OPEN",
        Scan.scanner_name == scan.scanner_name,
    )
    .distinct()
).all()

        verified_at = datetime.now(timezone.utc)

        for vulnerability in open_vulnerabilities:
            if vulnerability.id not in observed_vulnerability_ids:
                vulnerability.status = "VERIFIED_RESOLVED"
                vulnerability.resolved_at = verified_at
                vulnerability.last_verified_scan_id = scan_id


        scan.findings_count = len(findings)

        if scanner == "semgrep":
           scan.scanner_version = scan_data.get("version")
        else:
           scan.scanner_version = scan_data.get("Trivy", {}).get("Version")

        scan.exit_code = scan_data.get("exit_code")
        scan.status = "COMPLETED"
        scan.completed_at = datetime.now(timezone.utc)
        scan.duration_seconds = round(
           time.monotonic() - started,
           3,
        )

        db.add_all(findings)
        db.commit()
        db.refresh(scan)

        return {
            "id": scan.id,
            "repository_id": scan.repository_id,
            "status": scan.status,
            "scanner_name": scan.scanner_name,
            "scanner_version": scan.scanner_version,
            "findings_count": scan.findings_count,
            "duration_seconds": scan.duration_seconds,
            "started_at": scan.started_at,
            "completed_at": scan.completed_at,
        }

    except OutOfBoundsFindingError as exc:
        logger.warning(
            "Security scan produced finding outside repository boundary "
            "for scan %s: %s",
            scan_id,
            exc,
        )

        mark_scan_failed(
            db,
            scan_id,
            started,
            "The security scanner returned findings outside the repository boundary.",
        )

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                "The security scanner returned findings outside "
                "the repository boundary."
            ),
        )

    except (ScannerError, TrivyScannerError):
        logger.warning("Semgrep scan failed for scan %s.", scan_id)

        mark_scan_failed(
            db,
            scan_id,
            started,
            "The security scanner could not complete the scan.",
        )

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The security scanner could not complete the scan.",
        )

    except HTTPException:
        raise

    except Exception:
        logger.exception(
            "Unexpected error while processing scan %s.",
            scan_id,
        )

        mark_scan_failed(
            db,
            scan_id,
            started,
            "Scan result processing or database persistence failed.",
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to process or save scan results.",
        )


@router.get(
    "/{repository_id}/scans",
    summary="Get scan history for a repository",
)
def get_repository_scans(
    repository_id: int,
    db: Session = Depends(get_db),
):
    repository = db.scalar(
        select(Repository).where(Repository.id == repository_id)
    )

    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found.",
        )

    scans = db.scalars(
        select(Scan)
        .where(Scan.repository_id == repository_id)
        .order_by(Scan.started_at.desc(), Scan.id.desc())
    ).all()

    return [
        {
            "id": scan.id,
            "repository_id": scan.repository_id,
            "status": scan.status,
            "scanner_name": scan.scanner_name,
            "scanner_version": scan.scanner_version,
            "findings_count": scan.findings_count,
            "duration_seconds": scan.duration_seconds,
            "started_at": scan.started_at,
            "completed_at": scan.completed_at,
        }
        for scan in scans
    ]


@router.get(
    "/{repository_id}/scans/{scan_id}/findings",
    summary="Get findings for a scan",
)
def get_scan_findings(
    repository_id: int,
    scan_id: int,
    db: Session = Depends(get_db),
):
    scan = db.scalar(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.repository_id == repository_id,
        )
    )

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found for this repository.",
        )

    findings = db.scalars(
        select(Finding)
        .where(Finding.scan_id == scan_id)
        .order_by(Finding.id)
    ).all()

    return {
        "scan_id": scan.id,
        "repository_id": scan.repository_id,
        "status": scan.status,
        "findings_count": len(findings),
        "findings": [
            {
                "id": finding.id,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "file_path": finding.file_path,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "code_snippet": finding.code_snippet,
                "message": finding.message,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "status": finding.status,
                "exploitability": finding.exploitability,
                "risk_score": finding.risk_score,
                "risk_level": finding.risk_level,
                "assessment_status": finding.assessment_status,
                "missing_factors": finding.missing_factors,
                "factor_scores": finding.factor_scores,
            }
            for finding in findings
        ],
    }
