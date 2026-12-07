"""Permanent automated tests for the repository risk-context recalculation endpoint.

Covers:
- Updating repository exposure recalculates existing findings.
- Updating business impact recalculates existing findings.
- Findings with missing exploitability remain INCOMPLETE without inventing values.
- Findings belonging to other repositories remain unchanged.
- Finding status, vulnerability identity, and scan history remain unchanged.
- Transaction rollback when recalculation or persistence fails.
- Repository not found returns HTTP 404.
"""

from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ensure 'backend' directory is in Python's import search path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.v1.repositories import update_repository_risk_context
from app.core.database import Base
from app.models import Finding, Repository, Scan, Vulnerability
from app.schemas import RepositoryRiskContextUpdate
from app.services.risk_engine import AssessmentStatus, RiskLevel


class TestRepositoryRiskContextRecalculation(unittest.TestCase):
    """Test suite for PATCH /repositories/{id}/risk-context and finding recalculations."""

    def setUp(self):
        """Set up an in-memory SQLite database with fresh schema for each test."""
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(bind=self.engine)
        self.db = self.SessionLocal()

        # Seed Repository A (target repository)
        self.repo_a = Repository(
            name="PaymentGateway",
            local_path="C:/ApprovedRepos/payment-gateway",
            is_active=True,
            exposure="ISOLATED",
            business_impact="LOW",
        )

        # Seed Repository B (unrelated repository)
        self.repo_b = Repository(
            name="InternalDocs",
            local_path="C:/ApprovedRepos/internal-docs",
            is_active=True,
            exposure="INTERNAL",
            business_impact="LOW",
        )

        self.db.add_all([self.repo_a, self.repo_b])
        self.db.commit()

        # Seed Scans for Repository A
        self.scan_a1 = Scan(
            repository_id=self.repo_a.id,
            status="COMPLETED",
            scanner_name="semgrep",
            scanner_version="1.185.0",
            findings_count=2,
            started_at=datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc),
            completed_at=datetime(2026, 11, 20, 10, 1, 0, tzinfo=timezone.utc),
        )
        self.scan_a2 = Scan(
            repository_id=self.repo_a.id,
            status="COMPLETED",
            scanner_name="semgrep",
            scanner_version="1.185.0",
            findings_count=1,
            started_at=datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc),
            completed_at=datetime(2026, 11, 25, 10, 1, 0, tzinfo=timezone.utc),
        )

        # Seed Scan for Repository B
        self.scan_b1 = Scan(
            repository_id=self.repo_b.id,
            status="COMPLETED",
            scanner_name="semgrep",
            scanner_version="1.185.0",
            findings_count=1,
            started_at=datetime(2026, 11, 22, 10, 0, 0, tzinfo=timezone.utc),
            completed_at=datetime(2026, 11, 22, 10, 1, 0, tzinfo=timezone.utc),
        )

        self.db.add_all([self.scan_a1, self.scan_a2, self.scan_b1])
        self.db.commit()

        # Seed Vulnerability tracking entity for Repository A
        self.vuln_a = Vulnerability(
            repository_id=self.repo_a.id,
            identity_key="sqli_app_db.py_42",
            rule_id="vulnpilot.python.sql-injection",
            title="SQL Injection in db handler",
            status="OPEN",
            first_seen_at=datetime(2026, 11, 20, 10, 0, 30, tzinfo=timezone.utc),
            last_seen_at=datetime(2026, 11, 25, 10, 0, 30, tzinfo=timezone.utc),
            last_verified_scan_id=self.scan_a2.id,
        )
        self.db.add(self.vuln_a)
        self.db.commit()

        # Finding 1 (Repo A, Scan A1): HIGH severity, EASY exploitability
        # Initial score with ISOLATED (1) and LOW (2):
        # HIGH(8)*0.40 + EASY(8)*0.25 + ISOLATED(1)*0.15 + LOW(2)*0.20 = 3.20 + 2.00 + 0.15 + 0.40 = 5.75 (HIGH)
        self.finding_a1 = Finding(
            scan_id=self.scan_a1.id,
            vulnerability_id=self.vuln_a.id,
            rule_id="vulnpilot.python.sql-injection",
            title="SQL Injection in db handler",
            severity="HIGH",
            exploitability="EASY",
            file_path="app/db.py",
            start_line=42,
            end_line=45,
            code_snippet="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
            message="User input directly concatenated into SQL query.",
            status="OPEN",
            risk_score=5.75,
            risk_level="HIGH",
            assessment_status=AssessmentStatus.COMPLETE.value,
            missing_factors=[],
            factor_scores={"severity": 8, "exploitability": 8, "exposure": 1, "business_impact": 2},
        )

        # Finding 2 (Repo A, Scan A1): MEDIUM severity, missing exploitability (None)
        # Initial assessment: INCOMPLETE
        self.finding_a2_no_exploit = Finding(
            scan_id=self.scan_a1.id,
            rule_id="vulnpilot.python.xss",
            title="Reflected XSS in profile template",
            severity="MEDIUM",
            exploitability=None,
            file_path="app/templates/profile.html",
            start_line=88,
            end_line=88,
            code_snippet="<div>{{ user_input | safe }}</div>",
            message="Unescaped HTML rendering.",
            status="OPEN",
            risk_score=None,
            risk_level=None,
            assessment_status=AssessmentStatus.INCOMPLETE.value,
            missing_factors=["exploitability"],
            factor_scores={"severity": 5, "exposure": 1, "business_impact": 2},
        )

        # Finding 3 (Repo A, Scan A2): CRITICAL severity, MODERATE exploitability
        # Initial score with ISOLATED (1) and LOW (2):
        # CRITICAL(10)*0.40 + MODERATE(5)*0.25 + ISOLATED(1)*0.15 + LOW(2)*0.20 = 4.00 + 1.25 + 0.15 + 0.40 = 5.80 (HIGH)
        self.finding_a3 = Finding(
            scan_id=self.scan_a2.id,
            vulnerability_id=self.vuln_a.id,
            rule_id="vulnpilot.python.rce",
            title="Command Execution in export task",
            severity="CRITICAL",
            exploitability="MODERATE",
            file_path="app/tasks/export.py",
            start_line=12,
            end_line=14,
            code_snippet="os.system(f'tar -czf {archive_name}')",
            message="Arbitrary system command execution.",
            status="OPEN",
            risk_score=5.80,
            risk_level="HIGH",
            assessment_status=AssessmentStatus.COMPLETE.value,
            missing_factors=[],
            factor_scores={"severity": 10, "exploitability": 5, "exposure": 1, "business_impact": 2},
        )

        # Finding Other (Repo B, Scan B1): HIGH severity, EASY exploitability
        # Belongs to Repository B - MUST NEVER be modified when updating Repository A!
        self.finding_b1 = Finding(
            scan_id=self.scan_b1.id,
            rule_id="vulnpilot.python.path-traversal",
            title="Path Traversal in doc viewer",
            severity="HIGH",
            exploitability="EASY",
            file_path="docs/viewer.py",
            start_line=25,
            end_line=27,
            code_snippet="open(os.path.join(base_dir, filename))",
            message="Path traversal flaw.",
            status="OPEN",
            risk_score=6.20,
            risk_level="HIGH",
            assessment_status=AssessmentStatus.COMPLETE.value,
            missing_factors=[],
            factor_scores={"severity": 8, "exploitability": 8, "exposure": 4, "business_impact": 2},
        )

        self.db.add_all([
            self.finding_a1,
            self.finding_a2_no_exploit,
            self.finding_a3,
            self.finding_b1,
        ])
        self.db.commit()

    def tearDown(self):
        """Clean up the in-memory database session and dispose of the engine."""
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    # 1. Non-existent Repository Test
    def test_repository_not_found_returns_404(self):
        """Attempting to update risk context for an invalid repository ID returns 404."""
        context_in = RepositoryRiskContextUpdate(exposure="INTERNET_FACING")
        with self.assertRaises(HTTPException) as ctx:
            update_repository_risk_context(99999, context_in, self.db)

        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(ctx.exception.detail, "Repository not found.")

    # 2. Exposure Update Recalculates Findings
    def test_updating_repository_exposure_recalculates_existing_findings(self):
        """Updating exposure recalculates all complete findings across all repository scans."""
        # Update Repo A exposure from ISOLATED (1) -> INTERNET_FACING (10)
        # business_impact is omitted, so it remains LOW (2)
        context_in = RepositoryRiskContextUpdate(exposure="INTERNET_FACING")
        result = update_repository_risk_context(self.repo_a.id, context_in, self.db)

        # Verify repository update
        self.assertEqual(result.exposure, "INTERNET_FACING")
        self.assertEqual(result.business_impact, "LOW")

        # Refresh findings from database
        self.db.refresh(self.finding_a1)
        self.db.refresh(self.finding_a3)

        # Finding A1 recalculation:
        # HIGH(8)*0.40 + EASY(8)*0.25 + INTERNET_FACING(10)*0.15 + LOW(2)*0.20
        # = 3.20 + 2.00 + 1.50 + 0.40 = 7.10 (HIGH)
        self.assertEqual(self.finding_a1.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a1.risk_score, 7.10)
        self.assertEqual(self.finding_a1.risk_level, RiskLevel.HIGH.value)
        self.assertEqual(
            self.finding_a1.factor_scores,
            {"severity": 8, "exploitability": 8, "exposure": 10, "business_impact": 2},
        )
        self.assertEqual(self.finding_a1.missing_factors, [])

        # Finding A3 recalculation (from Scan A2):
        # CRITICAL(10)*0.40 + MODERATE(5)*0.25 + INTERNET_FACING(10)*0.15 + LOW(2)*0.20
        # = 4.00 + 1.25 + 1.50 + 0.40 = 7.15 (HIGH)
        self.assertEqual(self.finding_a3.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a3.risk_score, 7.15)
        self.assertEqual(self.finding_a3.risk_level, RiskLevel.HIGH.value)
        self.assertEqual(
            self.finding_a3.factor_scores,
            {"severity": 10, "exploitability": 5, "exposure": 10, "business_impact": 2},
        )

    # 3. Business Impact Update Recalculates Findings
    def test_updating_business_impact_recalculates_existing_findings(self):
        """Updating business impact recalculates existing findings correctly."""
        # Update Repo A business_impact from LOW (2) -> CRITICAL (10)
        # exposure is omitted, so it remains ISOLATED (1)
        context_in = RepositoryRiskContextUpdate(business_impact="CRITICAL")
        result = update_repository_risk_context(self.repo_a.id, context_in, self.db)

        # Verify repository update
        self.assertEqual(result.exposure, "ISOLATED")
        self.assertEqual(result.business_impact, "CRITICAL")

        self.db.refresh(self.finding_a1)
        self.db.refresh(self.finding_a3)

        # Finding A1 recalculation:
        # HIGH(8)*0.40 + EASY(8)*0.25 + ISOLATED(1)*0.15 + CRITICAL(10)*0.20
        # = 3.20 + 2.00 + 0.15 + 2.00 = 7.35 (HIGH)
        self.assertEqual(self.finding_a1.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a1.risk_score, 7.35)
        self.assertEqual(self.finding_a1.risk_level, RiskLevel.HIGH.value)
        self.assertEqual(
            self.finding_a1.factor_scores,
            {"severity": 8, "exploitability": 8, "exposure": 1, "business_impact": 10},
        )

        # Finding A3 recalculation:
        # CRITICAL(10)*0.40 + MODERATE(5)*0.25 + ISOLATED(1)*0.15 + CRITICAL(10)*0.20
        # = 4.00 + 1.25 + 0.15 + 2.00 = 7.40 (HIGH)
        self.assertEqual(self.finding_a3.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a3.risk_score, 7.40)
        self.assertEqual(self.finding_a3.risk_level, RiskLevel.HIGH.value)

    # 4. Both Factors Updated Together
    def test_updating_both_exposure_and_business_impact_recalculates_findings(self):
        """Updating both context fields recalculates findings and can promote risk level to CRITICAL."""
        # Exposure -> INTERNET_FACING (10), Business impact -> CRITICAL (10)
        context_in = RepositoryRiskContextUpdate(
            exposure="INTERNET_FACING",
            business_impact="CRITICAL",
        )
        result = update_repository_risk_context(self.repo_a.id, context_in, self.db)

        self.assertEqual(result.exposure, "INTERNET_FACING")
        self.assertEqual(result.business_impact, "CRITICAL")

        self.db.refresh(self.finding_a1)
        self.db.refresh(self.finding_a3)

        # Finding A1:
        # HIGH(8)*0.40 + EASY(8)*0.25 + INTERNET_FACING(10)*0.15 + CRITICAL(10)*0.20
        # = 3.20 + 2.00 + 1.50 + 2.00 = 8.70 (CRITICAL)
        self.assertEqual(self.finding_a1.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a1.risk_score, 8.70)
        self.assertEqual(self.finding_a1.risk_level, RiskLevel.CRITICAL.value)

        # Finding A3:
        # CRITICAL(10)*0.40 + MODERATE(5)*0.25 + INTERNET_FACING(10)*0.15 + CRITICAL(10)*0.20
        # = 4.00 + 1.25 + 1.50 + 2.00 = 8.75 (CRITICAL)
        self.assertEqual(self.finding_a3.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(self.finding_a3.risk_score, 8.75)
        self.assertEqual(self.finding_a3.risk_level, RiskLevel.CRITICAL.value)

    # 5. Missing Exploitability Preserves INCOMPLETE Assessment
    def test_findings_with_missing_exploitability_remain_incomplete(self):
        """Findings lacking exploitability remain INCOMPLETE without inventing default values."""
        context_in = RepositoryRiskContextUpdate(
            exposure="INTERNET_FACING",
            business_impact="CRITICAL",
        )
        update_repository_risk_context(self.repo_a.id, context_in, self.db)

        self.db.refresh(self.finding_a2_no_exploit)

        # Finding A2 had exploitability=None
        self.assertIsNone(self.finding_a2_no_exploit.exploitability)
        self.assertEqual(
            self.finding_a2_no_exploit.assessment_status,
            AssessmentStatus.INCOMPLETE.value,
        )
        self.assertIsNone(self.finding_a2_no_exploit.risk_score)
        self.assertIsNone(self.finding_a2_no_exploit.risk_level)
        self.assertEqual(self.finding_a2_no_exploit.missing_factors, ["exploitability"])
        self.assertEqual(
            self.finding_a2_no_exploit.factor_scores,
            {"severity": 5, "exposure": 10, "business_impact": 10},
        )

    # 6. Findings Belonging to Other Repositories Remain Unchanged
    def test_findings_belonging_to_other_repositories_remain_unchanged(self):
        """Findings belonging to other repositories are isolated and must never be touched."""
        context_in = RepositoryRiskContextUpdate(
            exposure="INTERNET_FACING",
            business_impact="CRITICAL",
        )
        update_repository_risk_context(self.repo_a.id, context_in, self.db)

        self.db.refresh(self.finding_b1)
        self.db.refresh(self.repo_b)

        # Repository B must remain unchanged
        self.assertEqual(self.repo_b.exposure, "INTERNAL")
        self.assertEqual(self.repo_b.business_impact, "LOW")

        # Finding B1 must retain its original scores and fields exactly
        self.assertEqual(self.finding_b1.risk_score, 6.20)
        self.assertEqual(self.finding_b1.risk_level, "HIGH")
        self.assertEqual(self.finding_b1.assessment_status, AssessmentStatus.COMPLETE.value)
        self.assertEqual(
            self.finding_b1.factor_scores,
            {"severity": 8, "exploitability": 8, "exposure": 4, "business_impact": 2},
        )

    # 7. Non-Risk Attributes Unchanged
    def test_finding_status_vulnerability_identity_and_scan_history_remain_unchanged(self):
        """Recalculation strictly updates risk assessment fields, leaving all tracking metadata intact."""
        context_in = RepositoryRiskContextUpdate(
            exposure="INTERNET_FACING",
            business_impact="CRITICAL",
        )
        update_repository_risk_context(self.repo_a.id, context_in, self.db)

        self.db.refresh(self.finding_a1)
        self.db.refresh(self.vuln_a)
        self.db.refresh(self.scan_a1)

        # Finding lifecycle and tracking fields preserved
        self.assertEqual(self.finding_a1.id, 1)
        self.assertEqual(self.finding_a1.scan_id, self.scan_a1.id)
        self.assertEqual(self.finding_a1.vulnerability_id, self.vuln_a.id)
        self.assertEqual(self.finding_a1.rule_id, "vulnpilot.python.sql-injection")
        self.assertEqual(self.finding_a1.title, "SQL Injection in db handler")
        self.assertEqual(self.finding_a1.severity, "HIGH")
        self.assertEqual(self.finding_a1.file_path, "app/db.py")
        self.assertEqual(self.finding_a1.start_line, 42)
        self.assertEqual(self.finding_a1.end_line, 45)
        self.assertEqual(self.finding_a1.status, "OPEN")
        self.assertIn("cursor.execute", self.finding_a1.code_snippet)

        # Vulnerability tracking entity preserved
        self.assertEqual(self.vuln_a.id, 1)
        self.assertEqual(self.vuln_a.repository_id, self.repo_a.id)
        self.assertEqual(self.vuln_a.identity_key, "sqli_app_db.py_42")
        self.assertEqual(self.vuln_a.status, "OPEN")
        self.assertEqual(self.vuln_a.last_verified_scan_id, self.scan_a2.id)

        # Scan metadata preserved
        self.assertEqual(self.scan_a1.id, 1)
        self.assertEqual(self.scan_a1.status, "COMPLETED")
        self.assertEqual(self.scan_a1.scanner_name, "semgrep")
        self.assertEqual(self.scan_a1.scanner_version, "1.185.0")
        self.assertEqual(self.scan_a1.findings_count, 2)

    # 8. Transaction Rollback on Failure
    def test_recalculation_failure_rolls_back_entire_transaction(self):
        """If risk assessment calculation or database commit fails, the entire transaction rolls back."""
        # Patch calculate_risk to raise an unexpected runtime error during recalculation
        with patch("app.api.v1.repositories.calculate_risk", side_effect=RuntimeError("Simulated engine failure")):
            context_in = RepositoryRiskContextUpdate(exposure="INTERNET_FACING")
            with self.assertRaises(HTTPException) as ctx:
                update_repository_risk_context(self.repo_a.id, context_in, self.db)

            self.assertEqual(ctx.exception.status_code, 500)
            self.assertEqual(ctx.exception.detail, "Unable to update repository risk context.")

        # Re-query fresh repository from DB to verify rollback
        db_fresh = self.SessionLocal()
        try:
            repo_reloaded = db_fresh.get(Repository, self.repo_a.id)
            finding_reloaded = db_fresh.get(Finding, self.finding_a1.id)

            # Repository exposure must NOT have been changed to INTERNET_FACING
            self.assertEqual(repo_reloaded.exposure, "ISOLATED")
            self.assertEqual(repo_reloaded.business_impact, "LOW")

            # Finding score must NOT have been modified
            self.assertEqual(finding_reloaded.risk_score, 5.75)
            self.assertEqual(finding_reloaded.risk_level, "HIGH")
        finally:
            db_fresh.close()


if __name__ == "__main__":
    unittest.main()
