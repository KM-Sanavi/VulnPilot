import sys
import tempfile
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

# Ensure 'backend' directory is in Python's import search path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import HTTPException

from app.api.v1.scans import (
    OutOfBoundsFindingError,
    clean_placeholder,
    create_scan,
    extract_code_snippet,
    normalise_finding,
    resolve_relative_path,
)
from app.models import Scan


class TestFindingNormalisation(unittest.TestCase):

    def setUp(self):
        self.db = MagicMock()
        self.repo_dir = "C:/ApprovedRepos/test-project"
        self.repository = SimpleNamespace(
            id=1,
            name="Test Repository",
            local_path=self.repo_dir,
            is_active=True,
            exposure="ISOLATED",
            business_impact="LOW",
        )
        self.db.scalar.return_value = self.repository

        self.created_scan = None

        def mock_add(obj):
            if isinstance(obj, Scan):
                self.created_scan = obj

        self.db.add.side_effect = mock_add

        def mock_get(model, id_):
            if model == Scan and self.created_scan is not None:
                return self.created_scan
            return None

        self.db.get.side_effect = mock_get

        def refresh_record(record):
            if isinstance(record, Scan) and record.id is None:
                record.id = 101

        self.db.refresh.side_effect = refresh_record

    # 1. Absolute to relative path conversion
    def test_absolute_to_relative_path_conversion(self):
        repo_path = Path(self.repo_dir)

        # Standard Windows absolute path with forward slashes
        rel = resolve_relative_path(
            "C:/ApprovedRepos/test-project/app/main.py",
            repo_path,
        )
        self.assertEqual(rel, "app/main.py")

        # Windows backslashes
        rel_backslashes = resolve_relative_path(
            "C:\\ApprovedRepos\\test-project\\app\\services\\scanner.py",
            repo_path,
        )
        self.assertEqual(rel_backslashes, "app/services/scanner.py")

        # Case-insensitive drive letter / path casing matching
        rel_case = resolve_relative_path(
            "c:/approvedrepos/test-project/src/db.py",
            repo_path,
        )
        self.assertEqual(rel_case, "src/db.py")

        # Relative path input relative to repository root
        rel_sub = resolve_relative_path("utils/helpers.py", repo_path)
        self.assertEqual(rel_sub, "utils/helpers.py")

    # 2. Out-of-repository path handling & Root directory rejection
    def test_out_of_repository_path_raises_error(self):
        repo_path = Path(self.repo_dir)

        # Path in a completely different directory
        with self.assertRaises(OutOfBoundsFindingError):
            resolve_relative_path("C:/OtherDirectory/secret.py", repo_path)

        # Traversal segment escaping repository root
        with self.assertRaises(OutOfBoundsFindingError):
            resolve_relative_path(
                "C:/ApprovedRepos/test-project/../other/secret.py",
                repo_path,
            )

        # Empty path
        with self.assertRaises(OutOfBoundsFindingError):
            resolve_relative_path("", repo_path)

        # Exact repository root as relative path ('.') must be rejected
        with self.assertRaises(OutOfBoundsFindingError):
            resolve_relative_path(".", repo_path)

        # Exact repository root as absolute path must be rejected
        with self.assertRaises(OutOfBoundsFindingError):
            resolve_relative_path(self.repo_dir, repo_path)

    @patch("app.api.v1.scans.run_semgrep")
    def test_out_of_repository_scan_fails_with_502(self, mock_semgrep):
        mock_semgrep.return_value = {
            "version": "1.185.0",
            "results": [
                {
                    "check_id": "python.audit.test",
                    "path": "C:/ExternalSystem/malicious.py",
                    "start": {"line": 1},
                    "end": {"line": 1},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Out of boundary finding",
                    },
                }
            ],
            "errors": [],
        }

        with self.assertRaises(HTTPException) as ctx:
            create_scan(1, self.db)

        # Must return 502 Bad Gateway
        self.assertEqual(ctx.exception.status_code, 502)
        self.assertIn("outside the repository boundary", ctx.exception.detail)

        # Explicitly verify the Scan record itself was marked FAILED with an error message
        self.assertIsNotNone(self.created_scan)
        self.assertEqual(self.created_scan.status, "FAILED")
        self.assertIn(
            "outside the repository boundary",
            self.created_scan.error_message,
        )

        # Verify findings were not persisted
        self.db.commit.assert_called()
        self.db.add_all.assert_not_called()

    # 3. Placeholder code snippet sanitisation & File extraction
    def test_placeholder_code_snippet_sanitisation(self):
        repo_path = Path(self.repo_dir)

        # When file does not exist on disk, placeholder 'requires login' should yield None
        raw_result_placeholder = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "WARNING",
                "message": "Warning finding",
                "lines": "requires login",
            },
        }
        finding = normalise_finding(raw_result_placeholder, 101, repo_path)
        self.assertIsNone(finding.code_snippet)

        # Case-insensitive variant 'Requires Login'
        raw_result_placeholder_case = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "WARNING",
                "message": "Warning finding",
                "lines": "  Requires Login  ",
            },
        }
        finding_case = normalise_finding(raw_result_placeholder_case, 101, repo_path)
        self.assertIsNone(finding_case.code_snippet)

        # Legitimate source code snippet preserved from fallback when file is not on disk
        raw_result_valid = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "WARNING",
                "message": "Warning finding",
                "lines": "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
            },
        }
        finding_valid = normalise_finding(raw_result_valid, 101, repo_path)
        self.assertEqual(
            finding_valid.code_snippet,
            "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        )

    # 4. Code snippet safe file extraction
    def test_extract_code_snippet_from_physical_file(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo_path = Path(tmp_dir)
            source_file = repo_path / "app.py"
            source_content = (
                "import os\n"
                "from db import get_db\n"
                "\n"
                "def get_user(username):\n"
                "    query = f'SELECT * FROM users WHERE name = {username}'\n"
                "    cursor.execute(query)\n"
                "    return cursor.fetchone()\n"
            )
            source_file.write_text(source_content, encoding="utf-8")

            # Extract lines 5 to 6 (the SQL injection lines)
            snippet = extract_code_snippet(repo_path, "app.py", 5, 6)
            expected = (
                "    query = f'SELECT * FROM users WHERE name = {username}'\n"
                "    cursor.execute(query)"
            )
            self.assertEqual(snippet, expected)

            # Single-line extraction (line 6)
            single_line = extract_code_snippet(repo_path, "app.py", 6, 6)
            self.assertEqual(single_line, "    cursor.execute(query)")

            # Extraction via normalise_finding should populate code_snippet directly from file
            raw_result = {
                "check_id": "vulnpilot.python.sql-injection",
                "path": "app.py",
                "start": {"line": 5},
                "end": {"line": 6},
                "extra": {
                    "severity": "ERROR",
                    "message": "SQL Injection",
                    "lines": "requires login",  # scanner returned placeholder, file extraction must override
                },
            }
            finding = normalise_finding(raw_result, 101, repo_path)
            self.assertEqual(finding.code_snippet, expected)

    def test_extract_code_snippet_limits_and_safety(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo_path = Path(tmp_dir)
            file_path = repo_path / "long_file.py"
            lines = [f"line {i}\n" for i in range(1, 51)]
            file_path.write_text("".join(lines), encoding="utf-8")

            # Bounded lines: request 30 lines, capped at max_lines=10
            snippet = extract_code_snippet(repo_path, "long_file.py", 5, 35, max_lines=10)
            snippet_lines = snippet.splitlines()
            self.assertEqual(len(snippet_lines), 10)
            self.assertEqual(snippet_lines[0], "line 5")
            self.assertEqual(snippet_lines[-1], "line 14")

            # Character limit capping
            snippet_capped = extract_code_snippet(
                repo_path, "long_file.py", 1, 10, max_chars=30
            )
            self.assertTrue(len(snippet_capped) <= 35)
            self.assertTrue(snippet_capped.endswith("..."))

            # Failure cases return None safely
            self.assertIsNone(extract_code_snippet(repo_path, "missing_file.py", 1, 2))
            self.assertIsNone(extract_code_snippet(repo_path, "../outside.py", 1, 2))
            self.assertIsNone(extract_code_snippet(repo_path, ".", 1, 2))
            self.assertIsNone(extract_code_snippet(repo_path, "", 1, 2))
            self.assertIsNone(extract_code_snippet(repo_path, "long_file.py", 100, 110))

    # 5. Placeholder fingerprint sanitisation & independent fallback
    def test_placeholder_fingerprint_sanitisation(self):
        repo_path = Path(self.repo_dir)

        # Both extra and result have placeholders -> None
        raw_result = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "fingerprint": "requires login",
            "extra": {
                "severity": "INFO",
                "message": "Info finding",
                "fingerprint": "requires login",
            },
        }
        finding = normalise_finding(raw_result, 101, repo_path)
        self.assertIsNone(finding.scanner_fingerprint)

        # Fallback: extra.fingerprint is a placeholder, but result.fingerprint is a valid hash
        valid_hash = "abc1234567890def"
        raw_result_fallback = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "fingerprint": valid_hash,
            "extra": {
                "severity": "INFO",
                "message": "Info finding",
                "fingerprint": "requires login",
            },
        }
        finding_fallback = normalise_finding(raw_result_fallback, 101, repo_path)
        self.assertEqual(finding_fallback.scanner_fingerprint, valid_hash)

        # Preferred: extra.fingerprint is valid, result.fingerprint is a placeholder
        raw_result_preferred = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "fingerprint": "requires login",
            "extra": {
                "severity": "INFO",
                "message": "Info finding",
                "fingerprint": "valid_extra_hash",
            },
        }
        finding_preferred = normalise_finding(raw_result_preferred, 101, repo_path)
        self.assertEqual(finding_preferred.scanner_fingerprint, "valid_extra_hash")

    # 6. Normal valid fingerprints
    def test_valid_fingerprint_preserved(self):
        repo_path = Path(self.repo_dir)
        valid_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        raw_result = {
            "check_id": "test.rule",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "HIGH",
                "message": "Finding with valid hash",
                "fingerprint": valid_hash,
            },
        }
        finding = normalise_finding(raw_result, 101, repo_path)
        self.assertEqual(finding.scanner_fingerprint, valid_hash)

    # 7. Rule ID handling
    def test_rule_id_uses_metadata_when_available(self):
        repo_path = Path(self.repo_dir)

        # When metadata.rule_id is provided, use it (clean rule ID)
        raw_result_with_metadata = {
            "check_id": "C.Users.test.scanner.rules.vulnpilot.python.sql-injection",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "ERROR",
                "message": "SQLi finding",
                "metadata": {
                    "rule_id": "vulnpilot.python.sql-injection",
                },
            },
        }
        finding_meta = normalise_finding(raw_result_with_metadata, 101, repo_path)
        self.assertEqual(finding_meta.rule_id, "vulnpilot.python.sql-injection")

        # When metadata.rule_id is NOT provided, preserve check_id exactly without stripping
        raw_result_without_metadata = {
            "check_id": "C.Users.test.scanner.rules.vulnpilot.python.sql-injection",
            "path": "app/vuln.py",
            "start": {"line": 5},
            "end": {"line": 5},
            "extra": {
                "severity": "ERROR",
                "message": "SQLi finding",
                "metadata": {},
            },
        }
        finding_raw = normalise_finding(raw_result_without_metadata, 101, repo_path)
        self.assertEqual(
            finding_raw.rule_id,
            "C.Users.test.scanner.rules.vulnpilot.python.sql-injection",
        )


if __name__ == "__main__":
    unittest.main()
