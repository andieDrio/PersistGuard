"""Allow Startup Folder rules and tenant-scoped case evidence."""

from alembic import op


revision = "0019_startup_folder_sources"
down_revision = "0018_scan_schedule_runs"
branch_labels = None
depends_on = None


def replace_constraints(sources: str) -> None:
    op.drop_constraint("ck_detection_rules_source", "detection_rules", type_="check")
    op.create_check_constraint("ck_detection_rules_source", "detection_rules", f"source IN ({sources})")
    op.drop_constraint("ck_case_findings_artifact", "case_findings", type_="check")
    op.create_check_constraint("ck_case_findings_artifact", "case_findings",
                               f"source IN ({sources}) AND artifact_index >= 0")


def upgrade() -> None:
    replace_constraints("'registry', 'scheduled_tasks', 'services', 'startup_folders'")


def downgrade() -> None:
    # PostgreSQL refuses the narrower constraint if new-source records remain.
    # Archive/remove those records explicitly; never silently discard evidence.
    replace_constraints("'registry', 'scheduled_tasks', 'services'")
