
"""add finding risk assessment fields

Revision ID: ff1f8d6d944d
Revises: e125f818d0f9
Create Date: 2026-11-24 20:01:45.693230

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "ff1f8d6d944d"
down_revision: Union[str, Sequence[str], None] = "e125f818d0f9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""

    op.add_column(
        "findings",
        sa.Column("exploitability", sa.String(length=50), nullable=True),
    )

    op.add_column(
        "findings",
        sa.Column("risk_score", sa.Float(), nullable=True),
    )

    op.add_column(
        "findings",
        sa.Column("risk_level", sa.String(length=50), nullable=True),
    )

    op.add_column(
        "findings",
        sa.Column(
            "assessment_status",
            sa.String(length=50),
            server_default="INCOMPLETE",
            nullable=False,
        ),
    )

    op.add_column(
        "findings",
        sa.Column(
            "missing_factors",
            sa.JSON(),
            server_default=sa.text("'[]'::json"),
            nullable=False,
        ),
    )

    op.add_column(
        "findings",
        sa.Column(
            "factor_scores",
            sa.JSON(),
            server_default=sa.text("'{}'::json"),
            nullable=False,
        ),
    )

    op.create_index(
        op.f("ix_findings_assessment_status"),
        "findings",
        ["assessment_status"],
        unique=False,
    )

    op.create_index(
        op.f("ix_findings_exploitability"),
        "findings",
        ["exploitability"],
        unique=False,
    )

    op.create_index(
        op.f("ix_findings_risk_level"),
        "findings",
        ["risk_level"],
        unique=False,
    )

    op.create_index(
        op.f("ix_findings_risk_score"),
        "findings",
        ["risk_score"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""

    op.drop_index(
        op.f("ix_findings_risk_score"),
        table_name="findings",
    )

    op.drop_index(
        op.f("ix_findings_risk_level"),
        table_name="findings",
    )

    op.drop_index(
        op.f("ix_findings_exploitability"),
        table_name="findings",
    )

    op.drop_index(
        op.f("ix_findings_assessment_status"),
        table_name="findings",
    )

    op.drop_column("findings", "factor_scores")
    op.drop_column("findings", "missing_factors")
    op.drop_column("findings", "assessment_status")
    op.drop_column("findings", "risk_level")
    op.drop_column("findings", "risk_score")
    op.drop_column("findings", "exploitability")
