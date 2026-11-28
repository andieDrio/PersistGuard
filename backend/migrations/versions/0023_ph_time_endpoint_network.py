"""Philippine display timezone and reported endpoint network identity."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision='0023_ph_time_endpoint_network'
down_revision='0022_automatic_alerts_iocs'
branch_labels=depends_on=None


def upgrade():
    op.alter_column('users','activity_timezone',server_default='Asia/Manila')
    op.execute("UPDATE users SET activity_timezone='Asia/Manila', profile_revision=profile_revision+1 WHERE activity_timezone <> 'Asia/Manila'")
    for name in ('ip_addresses','mac_addresses'):
        op.add_column('endpoints',sa.Column(name,postgresql.JSONB(),nullable=False,server_default=sa.text("'[]'::jsonb")))
    op.add_column('endpoints',sa.Column('network_reported_at',sa.DateTime(timezone=True)))


def downgrade():
    for name in ('network_reported_at','mac_addresses','ip_addresses'):
        op.drop_column('endpoints',name)
    op.alter_column('users','activity_timezone',server_default='Asia/Singapore')
