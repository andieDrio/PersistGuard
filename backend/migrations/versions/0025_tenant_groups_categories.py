"""Tenant categories and tenant-owned endpoint groups."""
import sqlalchemy as sa
from alembic import op

revision = "0025_tenant_groups_categories"
down_revision = "0024_alert_suppression"
branch_labels = depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("category", sa.Text(), nullable=False, server_default="private"))
    op.create_check_constraint("ck_organizations_category", "organizations", "category IN ('public', 'private')")

    op.create_table(
        "tenant_groups",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(trim(name)) BETWEEN 1 AND 100", name="ck_tenant_groups_name"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "organization_id", name="uq_tenant_groups_id_org"),
    )
    op.create_index("ix_tenant_groups_org", "tenant_groups", ["organization_id"])
    op.create_index("uq_tenant_groups_org_name", "tenant_groups", ["organization_id", sa.text("lower(name)")], unique=True)
    op.add_column("endpoints", sa.Column("group_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_endpoints_group_tenant", "endpoints", "tenant_groups",
        ["group_id", "organization_id"], ["id", "organization_id"],
    )


def downgrade():
    op.drop_constraint("fk_endpoints_group_tenant", "endpoints", type_="foreignkey")
    op.drop_column("endpoints", "group_id")
    op.drop_index("uq_tenant_groups_org_name", table_name="tenant_groups")
    op.drop_index("ix_tenant_groups_org", table_name="tenant_groups")
    op.drop_table("tenant_groups")
    op.drop_constraint("ck_organizations_category", "organizations", type_="check")
    op.drop_column("organizations", "category")
