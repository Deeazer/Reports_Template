"""Комментарии к версии отчёта: к проекту, разделу или находке.

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("report_snapshots")}
    if "comments" not in cols:
        op.add_column("report_snapshots", sa.Column("comments", sa.JSON(), nullable=True))


def downgrade():
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("report_snapshots")}
    if "comments" in cols:
        op.drop_column("report_snapshots", "comments")
