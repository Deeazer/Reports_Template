"""Архив проекта, дедлайн и исполнитель проекта

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-09

Идемпотентна: столбцы добавляются, только если их ещё нет.
Исполнитель из общих настроек копируется в существующие проекты, чтобы
раздел 1.6 не изменился после перехода на настройку в каждом проекте.
"""
import json

from alembic import op
import sqlalchemy as sa

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def _cols(table):
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _copy_default_executor():
    bind = op.get_bind()
    row = bind.execute(sa.text("SELECT value FROM settings WHERE key = 'executor'")).fetchone()
    if not row or row[0] is None:
        return
    value = row[0]
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict) or not value:
        return
    bind.execute(
        sa.text("UPDATE projects SET executor = CAST(:v AS json) "
                "WHERE executor IS NULL OR executor::text = '{}'"),
        {"v": json.dumps(value, ensure_ascii=False)},
    )


def upgrade():
    cols = _cols("projects")
    if "deadline" not in cols:
        op.add_column("projects", sa.Column("deadline", sa.String(length=10)))
    if "is_archived" not in cols:
        op.add_column("projects", sa.Column("is_archived", sa.Boolean(),
                                            nullable=False, server_default=sa.false()))
        op.create_index("ix_projects_is_archived", "projects", ["is_archived"])
    if "archived_at" not in cols:
        op.add_column("projects", sa.Column("archived_at", sa.DateTime()))
    if "executor" not in cols:
        op.add_column("projects", sa.Column("executor", sa.JSON(),
                                            server_default=sa.text("'{}'::json")))
        _copy_default_executor()


def downgrade():
    cols = _cols("projects")
    if "executor" in cols:
        op.drop_column("projects", "executor")
    if "archived_at" in cols:
        op.drop_column("projects", "archived_at")
    if "is_archived" in cols:
        op.drop_index("ix_projects_is_archived", table_name="projects")
        op.drop_column("projects", "is_archived")
    if "deadline" in cols:
        op.drop_column("projects", "deadline")
