"""add user token version for session revocation

Revision ID: 0007_user_token_version
Revises: 0006_truthful_scan_coverage
Create Date: 2026-12-19
"""

from alembic import op
import sqlalchemy as sa


revision = "0007_user_token_version"
down_revision = "0006_truthful_scan_coverage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("users")}
    if "token_version" not in columns:
        with op.batch_alter_table("users") as batch_op:
            batch_op.add_column(
                sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("0"))
            )
        op.execute(
            sa.text("UPDATE users SET token_version = -1 WHERE lower(email) = :email")
            .bindparams(email="demo@surfacewatch.dev")
        )


def downgrade() -> None:
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("users")}
    if "token_version" in columns:
        with op.batch_alter_table("users") as batch_op:
            batch_op.drop_column("token_version")
