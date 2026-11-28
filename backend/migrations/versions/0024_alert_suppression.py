"""Tenant alert cooldown and immutable suppressed observations."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0024_alert_suppression"
down_revision = "0023_ph_time_endpoint_network"
branch_labels = depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("suppression_enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("organizations", sa.Column("suppression_hours", sa.Integer(), nullable=False, server_default="24"))
    op.add_column("organizations", sa.Column("suppression_revision", sa.Integer(), nullable=False, server_default="1"))
    op.create_check_constraint("ck_org_suppression", "organizations", "suppression_hours BETWEEN 1 AND 72 AND suppression_revision > 0")
    op.add_column("detection_alerts", sa.Column("suppression_fingerprint", sa.Text()))
    op.create_index("ix_alert_suppression_lookup", "detection_alerts", ["organization_id", "endpoint_id", "created_at"])
    op.add_column("alert_evaluations", sa.Column("suppressed_alert_id", sa.Uuid()))
    op.add_column("alert_evaluations", sa.Column("suppressed_evidence", postgresql.JSONB(none_as_null=True)))
    op.create_check_constraint("ck_suppressed_evidence", "alert_evaluations", "(suppressed_alert_id IS NULL) = (suppressed_evidence IS NULL)")
    op.create_index("ix_alert_evaluation_suppressed", "alert_evaluations", ["organization_id", "suppressed_alert_id"])


def downgrade():
    op.drop_index("ix_alert_evaluation_suppressed", table_name="alert_evaluations")
    op.drop_constraint("ck_suppressed_evidence", "alert_evaluations", type_="check")
    op.drop_column("alert_evaluations", "suppressed_evidence")
    op.drop_column("alert_evaluations", "suppressed_alert_id")
    op.drop_index("ix_alert_suppression_lookup", table_name="detection_alerts")
    op.drop_column("detection_alerts", "suppression_fingerprint")
    op.drop_constraint("ck_org_suppression", "organizations", type_="check")
    for name in ("suppression_revision", "suppression_hours", "suppression_enabled"):
        op.drop_column("organizations", name)
