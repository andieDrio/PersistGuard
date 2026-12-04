"""Add tenant identity, agent capacity, and expiration metadata."""

import sqlalchemy as sa
from alembic import op

revision = "0028_tenant_lifecycle"
down_revision = "0027_user_account_lifecycle"
branch_labels = depends_on = None


def upgrade():
    op.execute("CREATE SEQUENCE persistguard_tenant_code_seq START WITH 1 INCREMENT BY 1")
    op.add_column(
        "organizations",
        sa.Column(
            "tenant_code",
            sa.Text(),
            nullable=False,
            server_default=sa.text(
                "('PG-' || lpad(nextval('persistguard_tenant_code_seq')::text, 6, '0'))"
            ),
        ),
    )
    op.add_column(
        "organizations",
        sa.Column("agent_capacity", sa.Integer(), nullable=False, server_default="100"),
    )
    op.add_column("organizations", sa.Column("expires_at", sa.Date(), nullable=True))
    op.create_unique_constraint("uq_organizations_tenant_code", "organizations", ["tenant_code"])
    op.create_check_constraint(
        "ck_org_agent_capacity",
        "organizations",
        "agent_capacity BETWEEN 1 AND 100000",
    )


def downgrade():
    op.drop_constraint("ck_org_agent_capacity", "organizations", type_="check")
    op.drop_constraint("uq_organizations_tenant_code", "organizations", type_="unique")
    op.drop_column("organizations", "expires_at")
    op.drop_column("organizations", "agent_capacity")
    op.drop_column("organizations", "tenant_code")
    op.execute("DROP SEQUENCE persistguard_tenant_code_seq")
