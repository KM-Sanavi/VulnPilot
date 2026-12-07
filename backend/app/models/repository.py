from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import Boolean, DateTime, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.scan import Scan


class Repository(Base):
    """SQLAlchemy 2.x ORM model representing a target codebase/repository."""

    __tablename__ = "repositories"

    # Primary key identifier
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Repository display name (e.g., 'PaymentGateway', 'UserAuth')
    name: Mapped[str] = mapped_column(String(255), nullable=False)

    # Absolute filesystem path to the authorized repository folder (must be unique)
    local_path: Mapped[str] = mapped_column(
        String(1024),
        unique=True,
        nullable=False,
        index=True,
    )

    # Optional descriptive notes about the repository
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Toggle to enable/disable scanning without deleting historical records
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default="true",
        nullable=False,
    )

    # Network exposure level ('ISOLATED', 'INTERNAL', 'INTERNET_FACING')
    exposure: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
        index=True,
    )

    # Business impact tier ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
    business_impact: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
        index=True,
    )

    # Timestamp recorded in UTC when the repository record is created
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships: one repository has many scans (cascades deletion)
    scans: Mapped[list["Scan"]] = relationship(
        "Scan",
        back_populates="repository",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<Repository(id={self.id}, name='{self.name}', "
            f"local_path='{self.local_path}', is_active={self.is_active})>"
        )
