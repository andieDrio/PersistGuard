"""Persist alert resolution metadata for analyst accountability."""
import sqlalchemy as sa
from alembic import op

revision = "0026_alert_resolution_audit"
down_revision = "0025_tenant_groups_categories"
branch_labels = depends_on = None


def upgrade():
    op.add_column("detection_alerts", sa.Column("resolution_comment", sa.Text(), nullable=True))
    op.add_column("detection_alerts", sa.Column("resolved_by", sa.Uuid(), nullable=True))
    op.add_column("detection_alerts", sa.Column("resolved_by_name", sa.Text(), nullable=True))
    op.add_column("detection_alerts", sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        "ck_detection_alert_resolution_metadata", "detection_alerts",
        "(status = 'resolved' AND ((resolution_comment IS NULL AND resolved_by IS NULL AND resolved_by_name IS NULL AND resolved_at IS NULL) OR (resolution_comment IS NOT NULL AND resolved_by IS NOT NULL AND resolved_by_name IS NOT NULL AND resolved_at IS NOT NULL))) OR (status <> 'resolved' AND resolution_comment IS NULL AND resolved_by IS NULL AND resolved_by_name IS NULL AND resolved_at IS NULL)",
    )


def downgrade():
    op.drop_constraint("ck_detection_alert_resolution_metadata", "detection_alerts", type_="check")
    op.drop_column("detection_alerts", "resolved_at")
    op.drop_column("detection_alerts", "resolved_by_name")
    op.drop_column("detection_alerts", "resolved_by")
    op.drop_column("detection_alerts", "resolution_comment")
