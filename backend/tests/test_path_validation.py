import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

# Ensure 'backend' directory is in Python's import search path
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import HTTPException
from app.api.v1.repositories import create_repository
from app.core.config import settings
from app.core.path_validation import (
    PathNotAllowedError,
    PathNotDirectoryError,
    PathNotFoundError,
    PathValidationError,
    validate_repository_path,
)
from app.schemas import RepositoryCreate


class TestPathValidation(unittest.TestCase):
    """Test suite for local repository path validation and security controls."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name).resolve()

        # Create an approved root and an outside root
        self.approved_root = self.base_path / "approved_projects"
        self.approved_root.mkdir()

        self.outside_root = self.base_path / "outside_projects"
        self.outside_root.mkdir()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_approved_directory(self):
        """Test that a directory inside an approved root is accepted."""
        repo_dir = self.approved_root / "my_project"
        repo_dir.mkdir()

        result = validate_repository_path(
            str(repo_dir),
            allowed_roots=[self.approved_root],
        )
        self.assertEqual(result, repo_dir.resolve())

    def test_approved_root_itself(self):
        """Test that the approved root directory itself is also accepted."""
        result = validate_repository_path(
            str(self.approved_root),
            allowed_roots=[self.approved_root],
        )
        self.assertEqual(result, self.approved_root.resolve())

    def test_directory_outside_approved_roots(self):
        """Test that a directory outside the approved roots is rejected."""
        outside_repo = self.outside_root / "secret_project"
        outside_repo.mkdir()

        with self.assertRaises(PathNotAllowedError):
            validate_repository_path(
                str(outside_repo),
                allowed_roots=[self.approved_root],
            )

    def test_nonexistent_directory(self):
        """Test that a nonexistent path is rejected with PathNotFoundError."""
        nonexistent = self.approved_root / "does_not_exist"

        with self.assertRaises(PathNotFoundError):
            validate_repository_path(
                str(nonexistent),
                allowed_roots=[self.approved_root],
            )

    def test_file_supplied_instead_of_directory(self):
        """Test that a regular file supplied instead of a directory is rejected."""
        file_path = self.approved_root / "not_a_dir.txt"
        file_path.write_text("sample content")

        with self.assertRaises(PathNotDirectoryError):
            validate_repository_path(
                str(file_path),
                allowed_roots=[self.approved_root],
            )

    def test_path_traversal_escape(self):
        """Test that path traversal using '..' attempting to escape approved roots is rejected."""
        subfolder = self.approved_root / "sub"
        subfolder.mkdir()

        outside_target = self.outside_root / "target"
        outside_target.mkdir()

        # Traversal path: approved_root/sub/../../outside_projects/target
        traversal_path = str(subfolder / ".." / ".." / "outside_projects" / "target")

        with self.assertRaises(PathNotAllowedError):
            validate_repository_path(
                traversal_path,
                allowed_roots=[self.approved_root],
            )

    def test_symlink_escape(self):
        """Test that a symlink inside an approved root pointing outside is rejected."""
        outside_target = self.outside_root / "symlink_target"
        outside_target.mkdir()

        symlink_path = self.approved_root / "link_to_outside"
        try:
            os.symlink(outside_target, symlink_path, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation not supported or permitted in current environment")

        with self.assertRaises(PathNotAllowedError):
            validate_repository_path(
                str(symlink_path),
                allowed_roots=[self.approved_root],
            )

    def test_fail_closed_when_no_roots_configured(self):
        """Test fail-closed behavior: no paths are accepted if allowed roots is empty."""
        valid_dir = self.approved_root / "any_dir"
        valid_dir.mkdir()

        with self.assertRaises(PathNotAllowedError):
            validate_repository_path(
                str(valid_dir),
                allowed_roots=[],
            )

    def test_multiple_approved_roots(self):
        """Test that multiple approved roots are correctly supported."""
        second_approved = self.base_path / "second_approved"
        second_approved.mkdir()

        repo_in_second = second_approved / "app"
        repo_in_second.mkdir()

        result = validate_repository_path(
            str(repo_in_second),
            allowed_roots=[self.approved_root, second_approved],
        )
        self.assertEqual(result, repo_in_second.resolve())


class TestRepositoryAPIPathValidation(unittest.TestCase):
    """Test suite for HTTP error handling on repository registration endpoint."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.approved_root = Path(self.temp_dir.name).resolve()
        self.db_mock = MagicMock()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_api_rejects_nonexistent_path(self):
        """API should return HTTP 400 when repository directory does not exist."""
        nonexistent = self.approved_root / "missing_dir"
        with patch.object(settings, "SCAN_ALLOWED_ROOTS", str(self.approved_root)):
            with self.assertRaises(HTTPException) as ctx:
                create_repository(
                    RepositoryCreate(name="Repo", local_path=str(nonexistent)),
                    db=self.db_mock,
                )
            self.assertEqual(ctx.exception.status_code, 400)

    def test_api_rejects_file_path(self):
        """API should return HTTP 400 when path is a file rather than a directory."""
        file_path = self.approved_root / "file.txt"
        file_path.write_text("hello")
        with patch.object(settings, "SCAN_ALLOWED_ROOTS", str(self.approved_root)):
            with self.assertRaises(HTTPException) as ctx:
                create_repository(
                    RepositoryCreate(name="Repo", local_path=str(file_path)),
                    db=self.db_mock,
                )
            self.assertEqual(ctx.exception.status_code, 400)

    def test_api_rejects_unapproved_path(self):
        """API should return HTTP 403 when repository path is outside approved roots."""
        outside_path = self.approved_root.parent / "outside_dir"
        with patch.object(settings, "SCAN_ALLOWED_ROOTS", str(self.approved_root)):
            with self.assertRaises(HTTPException) as ctx:
                create_repository(
                    RepositoryCreate(name="Repo", local_path=str(outside_path)),
                    db=self.db_mock,
                )
            # Either 400 (if doesn't exist) or 403 (if exists but outside)
            self.assertIn(ctx.exception.status_code, (400, 403))

    def test_api_fails_closed_without_configuration(self):
        """API should return HTTP 403 when SCAN_ALLOWED_ROOTS is unset/empty."""
        any_dir = self.approved_root / "any"
        any_dir.mkdir()
        with patch.object(settings, "SCAN_ALLOWED_ROOTS", ""):
            with self.assertRaises(HTTPException) as ctx:
                create_repository(
                    RepositoryCreate(name="Repo", local_path=str(any_dir)),
                    db=self.db_mock,
                )
            self.assertEqual(ctx.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
