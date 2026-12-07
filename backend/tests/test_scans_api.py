
import sys
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import HTTPException

from app.api.v1.scans import create_scan
from app.models import Scan


class TestScansAPI(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()

        self.repository = SimpleNamespace(
            id=1,
            name="Test Repository",
            local_path="C:/ApprovedRepos/test-project",
            is_active=True,
            exposure="ISOLATED",
            business_impact="LOW",
        )

        self.db.scalar.return_value = self.repository

        def refresh_record(record):
            if isinstance(record, Scan) and record.id is None:
                record.id = 101

        self.db.refresh.side_effect = refresh_record

    def test_repository_not_found(self):
        self.db.scalar.return_value = None

        with self.assertRaises(HTTPException) as context:
            create_scan(999, self.db)

        self.assertEqual(context.exception.status_code, 404)

    def test_inactive_repository_rejected(self):
        self.repository.is_active = False

        with self.assertRaises(HTTPException) as context:
            create_scan(1, self.db)

        self.assertEqual(context.exception.status_code, 404)

    @patch("app.api.v1.scans.run_semgrep")
    def test_successful_scan_without_findings(self, mock_semgrep):
        mock_semgrep.return_value = {
            "version": "1.185.0",
            "results": [],
            "errors": [],
        }

        response = create_scan(1, self.db)

        self.assertEqual(response["status"], "COMPLETED")
        self.assertEqual(response["findings_count"], 0)
        mock_semgrep.assert_called_once_with(
            self.repository.local_path
        )
        self.db.commit.assert_called()

    @patch("app.api.v1.scans.run_semgrep")
    def test_successful_scan_with_finding(self, mock_semgrep):
        mock_semgrep.return_value = {
            "version": "1.185.0",
            "results": [
                {
                    "check_id": "python.test.security",
                    "path": "app/example.py",
                    "start": {"line": 10},
                    "end": {"line": 12},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Test security finding",
                        "metadata": {
                            "shortDescription": "Test vulnerability",
                            "cwe": ["CWE-89"],
                        },
                        "lines": "example vulnerable code",
                    },
                }
            ],
            "errors": [],
        }

        response = create_scan(1, self.db)

        self.assertEqual(response["status"], "COMPLETED")
        self.assertEqual(response["findings_count"], 1)
        self.db.add_all.assert_called_once()

        saved_findings = self.db.add_all.call_args.args[0]
        self.assertEqual(len(saved_findings), 1)
        self.assertEqual(saved_findings[0].rule_id, "python.test.security")
        self.assertEqual(saved_findings[0].severity, "HIGH")
        self.assertEqual(saved_findings[0].start_line, 10)

    @patch("app.api.v1.scans.run_semgrep")
    def test_scanner_failure(self, mock_semgrep):
        mock_semgrep.side_effect = Exception("Scanner failed")

        with self.assertRaises(HTTPException) as context:
            create_scan(1, self.db)

        self.assertEqual(context.exception.status_code, 500)
        self.db.rollback.assert_called()

    @patch("app.api.v1.scans.run_semgrep")
    def test_scanner_timeout(self, mock_semgrep):
        from app.services.scanner import ScannerError

        mock_semgrep.side_effect = ScannerError(
            "The security scan exceeded its time limit."
        )

        with self.assertRaises(HTTPException) as context:
            create_scan(1, self.db)

        self.assertEqual(context.exception.status_code, 502)
        self.db.rollback.assert_called()


if __name__ == "__main__":
    unittest.main()
