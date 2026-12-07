from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.repository import Repository


class Scan(Base):
    """SQLAlchemy 2.x ORM model representing a security scan execution."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Foreign key linking the scan to the target repository
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Status of the scan execution ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')
    status: Mapped[str] = mapped_column(
        String(50),
        default="PENDING",
        server_default="PENDING",
        nullable=False,
        index=True,
    )

    # Total count of findings identified in this scan
    findings_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default="0",
        nullable=False,
    )

    # Error message / traceback if the scan failed or timed out
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Name of the security tool (default: 'semgrep')
    scanner_name: Mapped[str] = mapped_column(
        String(100),
        default="semgrep",
        server_default="semgrep",
        nullable=False,
    )

    # Version of the scanner tool used (e.g. '1.98.0')
    scanner_version: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True,
    )

    # Exit code returned by the scanner subprocess
    exit_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Scan duration in seconds
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # Timestamp when the scan was queued / initiated
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Timestamp when the scan finished (success or failure)
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Relationships
    repository: Mapped["Repository"] = relationship(
        "Repository",
        back_populates="scans",
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<Scan(id={self.id}, repository_id={self.repository_id}, "
            f"status='{self.status}', findings={self.findings_count})>"
        )

