"""Tenant-owned VirusTotal configuration/cache and shared credential quota."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0020_virustotal_connector"
down_revision = "0019_startup_folder_sources"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("virustotal_integrations",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), primary_key=True),
        sa.Column("encrypted_key", sa.LargeBinary()), sa.Column("credential_hash", sa.Text()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_test_at", sa.DateTime(timezone=True)), sa.Column("last_test_status", sa.Text()),
        sa.CheckConstraint("revision >= 0 AND (encrypted_key IS NULL) = (credential_hash IS NULL) "
                           "AND (NOT enabled OR encrypted_key IS NOT NULL)", name="ck_vt_integration_config"))
    op.create_table("virustotal_cache",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), primary_key=True),
        sa.Column("sha256", sa.Text(), primary_key=True), sa.Column("status", sa.Text(), nullable=False),
        sa.Column("report", postgresql.JSONB()),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$' AND status IN ('found', 'not_found') "
                           "AND (status = 'found') = (report IS NOT NULL) AND expires_at > checked_at", name="ck_vt_cache_result"))
    op.create_table("virustotal_quotas",
        sa.Column("credential_hash", sa.Text(), primary_key=True),
        sa.Column("next_request_at", sa.DateTime(timezone=True), nullable=False))


def downgrade():
    op.drop_table("virustotal_quotas")
    op.drop_table("virustotal_cache")
    op.drop_table("virustotal_integrations")
