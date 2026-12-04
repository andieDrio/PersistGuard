"""Persist alert ATT&CK mappings, tenant-scoped assignees, and activity timeline."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0029_alert_assignment_evidence"
down_revision = "0028_tenant_lifecycle"
branch_labels = depends_on = None


def upgrade():
    op.create_unique_constraint("uq_users_id_org", "users", ["id", "organization_id"])
    op.create_unique_constraint("uq_detection_alerts_id_org", "detection_alerts", ["id", "organization_id"])
    op.add_column(
        "detection_alerts",
        sa.Column("attack_techniques", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
    )
    op.add_column("detection_alerts", sa.Column("assigned_to_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.create_foreign_key(
        "fk_detection_alerts_assignee_org", "detection_alerts", "users",
        ["assigned_to_id", "organization_id"], ["id", "organization_id"],
    )
    op.execute("""
        UPDATE detection_alerts AS alert
        SET attack_techniques = COALESCE((
            SELECT jsonb_agg(DISTINCT finding.value->>'attack_technique')
            FROM jsonb_array_elements(COALESCE(alert.evidence->'findings', '[]'::jsonb)) AS finding(value)
            WHERE NULLIF(finding.value->>'attack_technique', '') IS NOT NULL
        ), '[]'::jsonb)
    """)
    op.create_table(
        "alert_activity_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("previous_assignee_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assignee_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("previous_status", sa.Text(), nullable=True),
        sa.Column("new_status", sa.Text(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(
            ["alert_id", "organization_id"], ["detection_alerts.id", "detection_alerts.organization_id"],
            name="fk_alert_activity_alert_org",
        ),
        sa.ForeignKeyConstraint(
            ["previous_assignee_id", "organization_id"], ["users.id", "users.organization_id"],
            name="fk_alert_activity_previous_assignee_org",
        ),
        sa.ForeignKeyConstraint(
            ["assignee_id", "organization_id"], ["users.id", "users.organization_id"],
            name="fk_alert_activity_assignee_org",
        ),
        sa.CheckConstraint(
            "event_type IN ('generated', 'assigned', 'triaged')",
            name="ck_alert_activity_event_type",
        ),
        sa.CheckConstraint(
            "previous_status IS NULL OR previous_status IN ('new', 'in_progress', 'resolved')",
            name="ck_alert_activity_previous_status",
        ),
        sa.CheckConstraint(
            "new_status IS NULL OR new_status IN ('new', 'in_progress', 'resolved')",
            name="ck_alert_activity_new_status",
        ),
    )
    op.create_index(
        "ix_alert_activity_org_alert_time",
        "alert_activity_events",
        ["organization_id", "alert_id", "occurred_at", "id"],
    )
    op.execute("""
        INSERT INTO alert_activity_events (organization_id, alert_id, actor_id, event_type, occurred_at)
        SELECT alert.organization_id, alert.id, audit.actor_id,
               CASE WHEN audit.action = 'alerts.generated' THEN 'generated' ELSE 'triaged' END,
               audit.occurred_at
        FROM audit_events AS audit
        JOIN detection_alerts AS alert
          ON alert.id = audit.target_id AND alert.organization_id = audit.organization_id
        WHERE audit.action IN ('alerts.generated', 'alerts.triage')
          AND audit.status_code BETWEEN 200 AND 299
    """)


def downgrade():
    op.drop_index("ix_alert_activity_org_alert_time", table_name="alert_activity_events")
    op.drop_table("alert_activity_events")
    op.drop_constraint("fk_detection_alerts_assignee_org", "detection_alerts", type_="foreignkey")
    op.drop_column("detection_alerts", "assigned_to_id")
    op.drop_column("detection_alerts", "attack_techniques")
    op.drop_constraint("uq_detection_alerts_id_org", "detection_alerts", type_="unique")
    op.drop_constraint("uq_users_id_org", "users", type_="unique")
