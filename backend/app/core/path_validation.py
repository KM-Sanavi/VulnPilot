from pathlib import Path
from typing import Sequence

from app.core.config import settings


class PathValidationError(Exception):
    """Base exception for repository path validation errors."""

    pass


class PathNotFoundError(PathValidationError):
    """Raised when the specified path does not exist."""

    pass


class PathNotDirectoryError(PathValidationError):
    """Raised when the specified path is not a directory."""

    pass


class PathNotAllowedError(PathValidationError):
    """Raised when the path is outside approved scan roots or no roots are configured."""

    pass


def validate_repository_path(
    raw_path: str,
    allowed_roots: Sequence[Path] | None = None,
) -> Path:
    """Validates that a local repository path exists, is a directory, and resides
    within one of the configured, approved root directories.

    - Resolves symlinks, relative segments ('..'), and junctions to their canonical target.
    - Resolves approved scan roots to ensure accurate containment checks.
    - Fails closed if no approved scan roots are provided or configured.
    - Returns the canonical absolute Path upon success.
    - Never reveals internal system paths in raised exceptions.
    """
    if not raw_path or not raw_path.strip():
        raise PathValidationError("Repository path cannot be empty.")

    # Use configured roots if not explicitly provided
    if allowed_roots is None:
        allowed_roots = settings.allowed_scan_roots

    # Fail closed: reject all paths if no allowed roots are configured
    if not allowed_roots:
        raise PathNotAllowedError(
            "Repository scanning is not permitted: no allowed scan roots are configured."
        )

    try:
        candidate_path = Path(raw_path.strip())
    except Exception:
        raise PathValidationError("The specified repository path format is invalid.")

    # Check existence
    try:
        if not candidate_path.exists():
            raise PathNotFoundError(
                "The specified repository path does not exist on the filesystem."
            )
    except OSError:
        raise PathValidationError(
            "An error occurred while accessing the repository path."
        )

    # Check directory status
    try:
        if not candidate_path.is_dir():
            raise PathNotDirectoryError(
                "The specified repository path is not a directory."
            )
    except OSError:
        raise PathValidationError(
            "An error occurred while inspecting the repository path."
        )

    # Canonicalize candidate path (resolves symlinks and '../' traversal)
    try:
        canonical_candidate = candidate_path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise PathValidationError("Could not resolve the canonical repository path.")

    # Validate candidate resides within at least one approved root
    is_permitted = False
    for root in allowed_roots:
        try:
            canonical_root = root.resolve(strict=False)
            # Check if candidate is the root itself or a descendant
            if canonical_candidate == canonical_root or canonical_candidate.is_relative_to(
                canonical_root
            ):
                is_permitted = True
                break
        except (ValueError, OSError, RuntimeError):
            continue

    if not is_permitted:
        raise PathNotAllowedError(
            "The repository path is outside the allowed scanning directories."
        )

    return canonical_candidate

