"""Add explicit user activation and authentication invalidation timestamp."""

import sqlalchemy as sa
from alembic import op

revision = "0027_user_account_lifecycle"
down_revision = "0026_alert_resolution_audit"
branch_labels = depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column(
        "users",
        sa.Column(
            "auth_changed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )


def downgrade():
    op.drop_column("users", "auth_changed_at")
    op.drop_column("users", "is_active")
