
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch, MagicMock

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.scanner import (
    run_semgrep,
    ScannerError,
    SEMGREP_EXE,
)


class TestSemgrepScanner(unittest.TestCase):

    @patch("app.services.scanner.subprocess.run")
    @patch("app.services.scanner.validate_repository_path")
    def test_successful_scan(self, mock_validate, mock_run):
        """Semgrep should return parsed JSON when the scan succeeds."""

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")
        mock_run.return_value = MagicMock(
            stdout=json.dumps({"results": [], "errors": []}),
            returncode=0,
        )

        result = run_semgrep("C:/ApprovedRepos/sample")

        self.assertEqual(
            result,
            {"results": [], "errors": [], "exit_code": 0},
        )
        mock_run.assert_called_once()

    @patch("app.services.scanner.subprocess.run")
    @patch("app.services.scanner.validate_repository_path")
    def test_scan_with_findings(self, mock_validate, mock_run):
        """Semgrep exit code 1 should still return its findings."""

        findings = {
            "results": [{"check_id": "python.lang.security.audit"}],
            "errors": [],
        }

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")
        mock_run.return_value = MagicMock(
            stdout=json.dumps(findings),
            returncode=1,
        )

        result = run_semgrep("C:/ApprovedRepos/sample")

        expected = {
            "results": [{"check_id": "python.lang.security.audit"}],
            "errors": [],
            "exit_code": 1,
        }
        self.assertEqual(result, expected)

    @patch("app.services.scanner.validate_repository_path")
    def test_unapproved_path(self, mock_validate):
        """An unapproved repository path should be rejected."""

        from app.core.path_validation import PathNotAllowedError

        mock_validate.side_effect = PathNotAllowedError(
            "Repository path is not allowed."
        )

        with self.assertRaises(ScannerError):
            run_semgrep("C:/Unapproved/sample")

    @patch("app.services.scanner.subprocess.run")
    @patch("app.services.scanner.validate_repository_path")
    def test_scan_timeout(self, mock_validate, mock_run):
        """A scan exceeding its time limit should raise ScannerError."""

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd="semgrep",
            timeout=120,
        )

        with self.assertRaises(ScannerError):
            run_semgrep("C:/ApprovedRepos/sample")

    @patch("app.services.scanner.subprocess.run")
    @patch("app.services.scanner.validate_repository_path")
    def test_invalid_json(self, mock_validate, mock_run):
        """Invalid JSON from Semgrep should raise ScannerError."""

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")
        mock_run.return_value = MagicMock(
            stdout="This is not JSON",
            returncode=0,
        )

        with self.assertRaises(ScannerError):
            run_semgrep("C:/ApprovedRepos/sample")

    @patch("app.services.scanner.subprocess.run")
    @patch("app.services.scanner.validate_repository_path")
    def test_scanner_execution_error(self, mock_validate, mock_run):
        """Unexpected Semgrep exit codes should raise ScannerError."""

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")
        mock_run.return_value = MagicMock(
            stdout=json.dumps({"results": [], "errors": []}),
            returncode=2,
        )

        with self.assertRaises(ScannerError):
            run_semgrep("C:/ApprovedRepos/sample")

    @patch("app.services.scanner.validate_repository_path")
    def test_missing_semgrep_executable(self, mock_validate):
        """A missing Semgrep executable should raise ScannerError."""

        mock_validate.return_value = Path("C:/ApprovedRepos/sample")

        with patch(
            "app.services.scanner.SEMGREP_EXE",
            Path("C:/missing/semgrep.exe"),
        ):
            with self.assertRaises(ScannerError):
                run_semgrep("C:/ApprovedRepos/sample")


if __name__ == "__main__":
    unittest.main()
