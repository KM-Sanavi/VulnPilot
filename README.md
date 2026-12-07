# VulnPilot
### Application Security & Vulnerability Management Platform

VulnPilot is a project focused on making application security findings easier to track, understand and prioritise.

It integrates **Semgrep** for Static Application Security Testing (SAST) and **Trivy** for Software Composition Analysis (SCA). It processes their scan results and helps track vulnerabilities across repeated scans.

## The Problem

Security scanners can generate multiple findings across different scans. Simply listing vulnerabilities doesn't make it easy to understand which issues need attention or whether a reported issue has actually been fixed.

VulnPilot explores how these findings can be organised, prioritised and tracked throughout their lifecycle.

## Key Features

- **Multi-scanner integration:** Uses Semgrep and Trivy to identify security issues in source code and dependencies.
- **Finding normalisation:** Converts scanner output into a consistent format.
- **Vulnerability tracking:** Maintains vulnerability records across multiple scans.
- **Duplicate handling:** Identifies recurring findings instead of creating unnecessary duplicates.
- **Context-based risk prioritisation:** Considers severity, exploitability and repository context.
- **Remediation verification:** Uses rescanning to check whether previously identified vulnerabilities have been resolved.
- **Scan history:** Maintains scan and finding records for tracking changes over time.

## Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, TypeScript |
| Database | PostgreSQL |
| SAST | Semgrep |
| SCA | Trivy |
| Database migrations | Alembic |

## Project Structure

```text
VulnPilot/
├── backend/
│   ├── app/
│   ├── alembic/
│   ├── tests/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   └── package.json
├── scanner/
│   └── rules/
├── .gitignore
└── README.md
```

## Current Development Status

VulnPilot is actively being developed. The current implementation includes scanner integration, finding normalisation, vulnerability tracking, risk assessment and remediation verification workflows.

The project is being built and tested incrementally, with further improvements planned.

## Learning Goals

Through VulnPilot, I'm exploring application security, vulnerability management, scanner integration, backend development, database design and the practical challenges of tracking security findings across repeated scans.

## Future Improvements

- Expand scanner coverage.
- Improve risk prioritisation.
- Enhance the dashboard and reporting experience.
- Add more comprehensive testing and validation.

---

*Built as a hands-on project to explore application security and vulnerability management.*