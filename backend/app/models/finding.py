
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, JSON, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.vulnerability import Vulnerability    
    

class Finding(Base):
    """SQLAlchemy model representing a detected vulnerability."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vulnerability_id: Mapped[Optional[int]] = mapped_column(
    ForeignKey("vulnerabilities.id", ondelete="SET NULL"),
    nullable=True,
    index=True,
    )

    rule_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)

    scanner_fingerprint: Mapped[Optional[str]] = mapped_column(
        String(512),
        nullable=True,
        index=True,
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)

    severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
    )

    file_path: Mapped[str] = mapped_column(
        String(1024),
        nullable=False,
        index=True,
    )

    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)

    code_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)

    cwe: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    owasp: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )

    # Risk assessment fields
    exploitability: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True, index=True
    )

    risk_score: Mapped[Optional[float]] = mapped_column(
        Float, nullable=True, index=True
    )

    risk_level: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True, index=True
    )

    assessment_status: Mapped[str] = mapped_column(
        String(50),
        default="INCOMPLETE",
        server_default="INCOMPLETE",
        nullable=False,
        index=True,
    )

    missing_factors: Mapped[list] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    factor_scores: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    # Remediation lifecycle state
    status: Mapped[str] = mapped_column(
        String(50),
        default="OPEN",
        server_default="OPEN",
        nullable=False,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    scan: Mapped["Scan"] = relationship(
        "Scan",
        back_populates="findings",
    )
    vulnerability: Mapped[Optional["Vulnerability"]] = relationship(
    "Vulnerability",
    )

    def __repr__(self) -> str:
        return (
            f"<Finding(id={self.id}, rule_id='{self.rule_id}', "
            f"severity='{self.severity}', risk_level='{self.risk_level}', "
            f"file='{self.file_path}:{self.start_line}')>"
        )
