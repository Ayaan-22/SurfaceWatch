"""add truthful scan resolution and assessment telemetry

Revision ID: 0006_truthful_scan_coverage
Revises: 0005_scan_asset_results
Create Date: 2026-07-12
"""

from alembic import op
import sqlalchemy as sa


revision = "0006_truthful_scan_coverage"
down_revision = "0005_scan_asset_results"
branch_labels = None
depends_on = None


def _columns(table_name: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    return {column["name"] for column in inspector.get_columns(table_name)}


def upgrade() -> None:
    scan_columns = _columns("scans")
    with op.batch_alter_table("scans") as batch_op:
        for name in (
            "targets_resolved",
            "targets_unresolved",
            "targets_assessed",
            "checks_skipped",
            "resolution_percent",
            "assessment_percent",
        ):
            if name not in scan_columns:
                batch_op.add_column(sa.Column(name, sa.Integer(), nullable=False, server_default=sa.text("0")))

    # Reconcile historical manifests without pretending that unresolved targets
    # completed HTTP, TLS, port, header, or exposure work.
    op.execute(
        sa.text(
            "UPDATE scans SET "
            "targets_resolved = (SELECT COUNT(*) FROM scan_asset_results r "
            "WHERE r.scan_id = scans.id AND r.scan_status IN ('completed', 'partial', 'blocked')), "
            "targets_unresolved = (SELECT COUNT(*) FROM scan_asset_results r "
            "WHERE r.scan_id = scans.id AND r.scan_status = 'unresolved'), "
            "targets_assessed = (SELECT COUNT(*) FROM scan_asset_results r "
            "WHERE r.scan_id = scans.id AND r.scan_status IN ('completed', 'partial'))"
        )
    )
    op.execute(
        sa.text(
            "UPDATE scans SET checks_skipped = targets_unresolved * "
            "(CASE WHEN scan_profile = 'aggressive' THEN 4 ELSE 3 END)"
        )
    )
    op.execute(
        sa.text(
            "UPDATE scans SET checks_completed = CASE "
            "WHEN checks_completed >= checks_skipped THEN checks_completed - checks_skipped "
            "ELSE checks_completed END"
        )
    )
    op.execute(
        sa.text(
            "UPDATE scans SET "
            "resolution_percent = CASE WHEN assets_discovered > 0 "
            "THEN CAST(ROUND((targets_resolved * 100.0) / assets_discovered) AS INTEGER) ELSE 0 END, "
            "assessment_percent = CASE WHEN targets_resolved > 0 "
            "THEN CAST(ROUND((targets_assessed * 100.0) / targets_resolved) AS INTEGER) ELSE 0 END, "
            "coverage_percent = CASE WHEN assets_discovered > 0 "
            "THEN CAST(ROUND((checks_completed * 100.0) / "
            "(assets_discovered * (CASE WHEN scan_profile = 'aggressive' THEN 5 ELSE 4 END))) AS INTEGER) "
            "ELSE 0 END"
        )
    )


def downgrade() -> None:
    scan_columns = _columns("scans")
    with op.batch_alter_table("scans") as batch_op:
        for name in (
            "assessment_percent",
            "resolution_percent",
            "checks_skipped",
            "targets_assessed",
            "targets_unresolved",
            "targets_resolved",
        ):
            if name in scan_columns:
                batch_op.drop_column(name)
