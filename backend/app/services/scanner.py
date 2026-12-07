
import json
import subprocess
from pathlib import Path
from typing import Any

from app.core.path_validation import (
    PathValidationError,
    validate_repository_path,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]

SEMGREP_EXE = (
    PROJECT_ROOT
    / "scanner"
    / ".venv"
    / "Scripts"
    / "semgrep.exe"
)

SEMGREP_RULES = (
    PROJECT_ROOT
    / "scanner"
    / "rules"
    / "vulnpilot.yml"
)


class ScannerError(Exception):
    """Raised when the Semgrep scanner cannot complete a scan."""


def run_semgrep(
    repository_path: str,
    timeout: int = 120,
) -> dict[str, Any]:
    """Validate an authorised repository and run Semgrep."""

    try:
        repo_path = validate_repository_path(repository_path)
    except PathValidationError as exc:
        raise ScannerError(str(exc)) from exc

    if not SEMGREP_EXE.is_file():
        raise ScannerError("Semgrep executable was not found.")

    if not SEMGREP_RULES.is_file():
        raise ScannerError("VulnPilot security rules were not found.")

    command = [
        str(SEMGREP_EXE),
        "scan",
        "--json",
        "--metrics=off",
        "--config",
        str(SEMGREP_RULES),
        "--",
        str(repo_path),
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )

    except subprocess.TimeoutExpired as exc:
        raise ScannerError(
            "The security scan exceeded its time limit."
        ) from exc

    except OSError as exc:
        raise ScannerError(
            "Unable to start the Semgrep scanner."
        ) from exc

    try:
        scan_data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerError(
            "Semgrep returned invalid JSON output."
        ) from exc

    
    if result.returncode not in (0, 1):
        raise ScannerError(
            "Semgrep reported a scanner execution error."
        )

    errors = scan_data.get("errors", [])

    if not isinstance(errors, list) or errors:
        raise ScannerError(
            "Semgrep reported errors during the scan."
        )

    scan_data["exit_code"] = result.returncode

    return scan_data
        
            
        

    
