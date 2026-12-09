"""Версии отчёта, ревьюер проекта и библиотека находок.

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def _has_table(name):
    return sa.inspect(op.get_bind()).has_table(name)


def upgrade():
    bind = op.get_bind()
    cols = {c["name"] for c in sa.inspect(bind).get_columns("projects")}
    if "reviewer_id" not in cols:
        op.add_column("projects", sa.Column("reviewer_id", sa.Integer(), nullable=True))
        op.create_foreign_key("fk_projects_reviewer", "projects", "users",
                              ["reviewer_id"], ["id"])
    if "archived_snapshot_id" not in cols:
        # без FK: report_snapshots создаётся в этой же миграции
        op.add_column("projects", sa.Column("archived_snapshot_id", sa.Integer(), nullable=True))

    if not _has_table("report_snapshots"):
        op.create_table(
            "report_snapshots",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
            sa.Column("comment", sa.Text(), nullable=True),
            sa.Column("review_comment", sa.Text(), nullable=True),
            sa.Column("comments", sa.JSON(), nullable=True),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("settings", sa.JSON(), nullable=False),
            sa.Column("checks", sa.JSON(), nullable=True),
            sa.Column("files", sa.JSON(), nullable=True),
            sa.Column("docx_path", sa.String(512), nullable=True),
            sa.Column("docx_sha256", sa.String(64), nullable=True),
            sa.Column("docx_size", sa.Integer(), nullable=True),
            sa.Column("pdf_path", sa.String(512), nullable=True),
            sa.Column("pdf_sha256", sa.String(64), nullable=True),
            sa.Column("pdf_size", sa.Integer(), nullable=True),
            sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("approved_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("approved_at", sa.DateTime(), nullable=True),
            sa.Column("sent_at", sa.DateTime(), nullable=True),
            sa.UniqueConstraint("project_id", "version", name="uq_report_snapshot_version"),
        )
        op.create_index("ix_report_snapshots_project_id", "report_snapshots", ["project_id"])
        op.create_index("ix_report_snapshots_status", "report_snapshots", ["status"])
        op.create_index("ix_report_snapshots_created_at", "report_snapshots", ["created_at"])

    if not _has_table("finding_templates"):
        op.create_table(
            "finding_templates",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("title", sa.String(1024), nullable=False),
            sa.Column("category", sa.String(256), nullable=True),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("recommendations", sa.Text(), nullable=True),
            sa.Column("cvss_vector", sa.String(256), nullable=True),
            sa.Column("fstec_k", sa.String(32), nullable=True),
            sa.Column("fstec_l", sa.String(32), nullable=True),
            sa.Column("fstec_p", sa.String(32), nullable=True),
            sa.Column("fstec_e", sa.String(32), nullable=True),
            sa.Column("fstec_h", sa.String(32), nullable=True),
            sa.Column("owasp", sa.String(16), nullable=True),
            sa.Column("wstg", sa.String(16), nullable=True),
            sa.Column("threat_codes", sa.JSON(), nullable=True),
            sa.Column("tags", sa.JSON(), nullable=True),
            sa.Column("language", sa.String(8), nullable=True, server_default="ru"),
            sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_finding_templates_title", "finding_templates", ["title"])


def downgrade():
    if _has_table("finding_templates"):
        op.drop_table("finding_templates")
    if _has_table("report_snapshots"):
        op.drop_table("report_snapshots")
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("projects")}
    if "archived_snapshot_id" in cols:
        op.drop_column("projects", "archived_snapshot_id")
    if "reviewer_id" in cols:
        try:
            op.drop_constraint("fk_projects_reviewer", "projects", type_="foreignkey")
        except Exception:
            pass
        op.drop_column("projects", "reviewer_id")
