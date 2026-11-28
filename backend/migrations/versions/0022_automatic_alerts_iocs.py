"""Automatic scan alerts and shared IOC metadata."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0022_automatic_alerts_iocs"
down_revision = "0021_administrator_workspace"
branch_labels = depends_on = None


def upgrade():
    op.add_column('indicators', sa.Column('comment', sa.Text(), nullable=False, server_default=''))
    op.add_column('indicators', sa.Column('severity', sa.Text(), nullable=False, server_default='medium'))
    op.add_column('indicators', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()))
    op.create_check_constraint('ck_indicators_severity','indicators', "severity IN ('critical','high','medium','low','info')")
    op.create_table('alert_evaluations',
        sa.Column('scan_job_id',sa.Uuid(),primary_key=True),
        sa.Column('organization_id',sa.Uuid(),nullable=False),
        sa.Column('evaluated_at',sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.Column('finding_count',sa.Integer(),nullable=False),
        sa.ForeignKeyConstraint(['scan_job_id','organization_id'],['scan_jobs.id','scan_jobs.organization_id']),
        sa.CheckConstraint('finding_count >= 0',name='ck_alert_evaluation_count'))
    op.create_table('detection_alerts',
        sa.Column('id',sa.Uuid(),primary_key=True),
        sa.Column('organization_id',sa.Uuid(),nullable=False),
        sa.Column('scan_job_id',sa.Uuid(),nullable=False),
        sa.Column('endpoint_id',sa.Uuid(),nullable=False),
        sa.Column('hostname',sa.Text(),nullable=False),
        sa.Column('severity',sa.Text(),nullable=False),
        sa.Column('score',sa.Integer(),nullable=False),
        sa.Column('finding_count',sa.Integer(),nullable=False),
        sa.Column('evidence',postgresql.JSONB(),nullable=False),
        sa.Column('status',sa.Text(),nullable=False,server_default='new'),
        sa.Column('revision',sa.Integer(),nullable=False,server_default='1'),
        sa.Column('detected_at',sa.DateTime(timezone=True),nullable=False),
        sa.Column('created_at',sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()),
        sa.ForeignKeyConstraint(['scan_job_id','organization_id'],['scan_jobs.id','scan_jobs.organization_id']),
        sa.ForeignKeyConstraint(['endpoint_id','organization_id'],['endpoints.id','endpoints.organization_id']),
        sa.UniqueConstraint('scan_job_id',name='uq_detection_alert_scan'),
        sa.CheckConstraint("status IN ('new','in_progress','resolved')",name='ck_detection_alert_status'),
        sa.CheckConstraint("severity IN ('critical','high','medium','low','info')",name='ck_detection_alert_severity'),
        sa.CheckConstraint('score > 0 AND score <= 100 AND finding_count > 0 AND revision > 0',name='ck_detection_alert_values'))
    op.create_index('ix_detection_alert_org_created','detection_alerts',['organization_id','created_at','id'])


def downgrade():
    op.drop_table('detection_alerts')
    op.drop_table('alert_evaluations')
    op.drop_constraint('ck_indicators_severity','indicators',type_='check')
    for name in ('updated_at','severity','comment'):
        op.drop_column('indicators',name)
