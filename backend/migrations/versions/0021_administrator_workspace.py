"""Platform grants, profile/notification preferences, blocklist and custom keys."""
from alembic import op
import sqlalchemy as sa

revision = "0021_administrator_workspace"
down_revision = "0020_virustotal_connector"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("revision", sa.Integer(), nullable=False, server_default="1"))
    for column in (
        sa.Column("platform_admin", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("display_name", sa.Text()),
        sa.Column("activity_timezone", sa.Text(), nullable=False, server_default="Asia/Singapore"),
        sa.Column("notifications_enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("notifications_seen_at", sa.DateTime(timezone=True)),
        sa.Column("profile_revision", sa.Integer(), nullable=False, server_default="1"),
    ):
        op.add_column("users", column)
    op.create_check_constraint("ck_users_platform_admin", "users", "NOT platform_admin OR role = 'admin'")
    op.add_column("indicators", sa.Column("is_blocklisted", sa.Boolean(), nullable=False, server_default="false"))
    op.add_column("indicators", sa.Column("revision", sa.Integer(), nullable=False, server_default="1"))
    op.create_table("custom_api_integrations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("platform_name", sa.Text(), nullable=False), sa.Column("encrypted_key", sa.LargeBinary(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("revision > 0", name="ck_custom_api_revision"))
    op.create_index("uq_custom_api_platform", "custom_api_integrations", ["organization_id", sa.text("lower(platform_name)")], unique=True)


def downgrade():
    op.drop_table("custom_api_integrations")
    for column in ("revision", "is_blocklisted"):
        op.drop_column("indicators", column)
    op.drop_constraint("ck_users_platform_admin", "users", type_="check")
    for column in ("profile_revision", "notifications_seen_at", "notifications_enabled", "activity_timezone", "display_name", "platform_admin"):
        op.drop_column("users", column)
    op.drop_column("organizations", "revision")
