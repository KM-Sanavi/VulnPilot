
import json
import subprocess
from typing import Any
import os

from app.core.path_validation import (
    PathValidationError,
    validate_repository_path,
)


class TrivyScannerError(Exception):
    """Raised when Trivy cannot complete a scan."""



def run_trivy(
    repository_path: str,
    timeout: int = 300,
) -> dict[str, Any]:
    """Run Trivy filesystem vulnerability scanning."""

    try:
        repo_path = validate_repository_path(repository_path)
    except PathValidationError as exc:
        raise TrivyScannerError(str(exc)) from exc

    command = [
        os.path.join(
            r"C:\Users\saanvikm\Downloads\trivy_0.77.0_windows-64bit",
            "trivy.exe",
        ),
        "fs",
        "--format",
        "json",
        "--scanners",
        "vuln",
        "--skip-dirs",
        ".git",
        "--",
        str(repo_path),
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            shell=False,
            check=False,
        )

    except subprocess.TimeoutExpired as exc:
        raise TrivyScannerError(
            "The Trivy scan exceeded its time limit."
        ) from exc

    except OSError as exc:
        raise TrivyScannerError(
            "Unable to start the Trivy scanner."
        ) from exc

    if result.returncode != 0:
        error_output = result.stderr.decode("utf-8", errors="replace")
        raise TrivyScannerError(
            f"Trivy reported a scanner execution error: {error_output[:1000]}"
        )

    try:
        scan_data = json.loads(result.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TrivyScannerError(
            "Trivy returned invalid JSON output."
        ) from exc

    if not isinstance(scan_data, dict):
        raise TrivyScannerError(
            "Trivy returned an unexpected result format."
        )

    scan_data["exit_code"] = result.returncode

    return scan_data
