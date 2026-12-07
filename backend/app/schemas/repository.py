
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


ExposureLevel = Literal["ISOLATED", "INTERNAL", "INTERNET_FACING"]
BusinessImpactLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class RepositoryBase(BaseModel):
    """Shared fields for Repository schemas."""

    name: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="The display name of the software repository.",
        examples=["VulnPilot-Core"],
    )
    local_path: str = Field(
        ...,
        min_length=1,
        max_length=1024,
        description="Absolute local filesystem path to the authorized repository folder.",
        examples=["C:/projects/vulnpilot"],
    )
    description: Optional[str] = Field(
        default=None,
        description="Optional descriptive notes or context about this repository.",
    )


class RepositoryCreate(RepositoryBase):
    """Schema for incoming repository creation payloads."""

    model_config = ConfigDict(extra="forbid")


class RepositoryRiskContextUpdate(BaseModel):
    """Schema for updating repository risk context."""

    exposure: Optional[ExposureLevel] = Field(
        default=None,
        description="Network exposure level of the repository.",
    )
    business_impact: Optional[BusinessImpactLevel] = Field(
        default=None,
        description="Business impact if this repository is compromised.",
    )

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def validate_at_least_one_field(self):
        if not self.model_fields_set:
            raise ValueError("Provide at least one risk context field to update.")
        return self


class RepositoryResponse(RepositoryBase):
    """Schema for returning repository data to clients."""

    id: int = Field(...)
    is_active: bool = Field(...)
    exposure: Optional[ExposureLevel] = Field(default=None)
    business_impact: Optional[BusinessImpactLevel] = Field(default=None)
    created_at: datetime = Field(...)

    model_config = ConfigDict(from_attributes=True)
