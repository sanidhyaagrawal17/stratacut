"""Initial normalized 8-table StrataCut schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-19 18:00:00

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("blast_radius_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("reachable_crown_jewels", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_attack_paths", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expected_flows_passed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("expected_flows_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('pending','completed','failed')", name="ck_scans_status"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "iac_artifacts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("artifact_type", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_iac_artifacts_scan_id", "iac_artifacts", ["scan_id"], unique=False)
    op.create_index(
        "ix_iac_artifacts_scan_file_path",
        "iac_artifacts",
        ["scan_id", "file_path"],
        unique=False,
    )

    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("node_key", sa.String(length=512), nullable=False),
        sa.Column("node_type", sa.String(length=128), nullable=False),
        sa.Column("cloud", sa.String(length=64), nullable=False),
        sa.Column("is_entrypoint", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_crown_jewel", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("attributes", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id", "node_key", name="uq_graph_nodes_scan_node_key"),
    )
    op.create_index(
        "ix_graph_nodes_scan_node_type",
        "graph_nodes",
        ["scan_id", "node_type"],
        unique=False,
    )

    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("source_key", sa.String(length=512), nullable=False),
        sa.Column("target_key", sa.String(length=512), nullable=False),
        sa.Column("edge_type", sa.String(length=128), nullable=False),
        sa.Column("layer", sa.String(length=64), nullable=False),
        sa.Column("risk", sa.String(length=32), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("attributes", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_graph_edges_scan_layer_risk",
        "graph_edges",
        ["scan_id", "layer", "risk"],
        unique=False,
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("layer", sa.String(length=64), nullable=False),
        sa.Column("resource_ref", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "severity IN ('critical','high','medium','low','info')",
            name="ck_findings_severity",
        ),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_findings_scan_severity",
        "findings",
        ["scan_id", "severity"],
        unique=False,
    )

    op.create_table(
        "attack_paths",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("entrypoint_key", sa.String(length=512), nullable=False),
        sa.Column("crown_jewel_key", sa.String(length=512), nullable=False),
        sa.Column("hop_count", sa.Integer(), nullable=False),
        sa.Column("node_sequence", sa.JSON(), nullable=False),
        sa.Column("edge_types", sa.JSON(), nullable=False),
        sa.Column("layers_crossed", sa.JSON(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.CheckConstraint("hop_count >= 1", name="ck_attack_paths_hop_count"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_attack_paths_scan_hop_count",
        "attack_paths",
        ["scan_id", "hop_count"],
        unique=False,
    )

    op.create_table(
        "synthesized_patches",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("patch_kind", sa.String(length=128), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("unified_diff", sa.Text(), nullable=False),
        sa.Column("patched_content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_synthesized_patches_scan_file_path",
        "synthesized_patches",
        ["scan_id", "file_path"],
        unique=False,
    )

    op.create_table(
        "verification_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("before_attack_paths", sa.Integer(), nullable=False),
        sa.Column("after_attack_paths", sa.Integer(), nullable=False),
        sa.Column("before_blast_radius", sa.Float(), nullable=False),
        sa.Column("after_blast_radius", sa.Float(), nullable=False),
        sa.Column("expected_flows_preserved", sa.Boolean(), nullable=False),
        sa.Column("expected_flows_passed", sa.Integer(), nullable=False),
        sa.Column("expected_flows_total", sa.Integer(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_verification_runs_scan_verified_at",
        "verification_runs",
        ["scan_id", "verified_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_verification_runs_scan_verified_at", table_name="verification_runs")
    op.drop_table("verification_runs")

    op.drop_index("ix_synthesized_patches_scan_file_path", table_name="synthesized_patches")
    op.drop_table("synthesized_patches")

    op.drop_index("ix_attack_paths_scan_hop_count", table_name="attack_paths")
    op.drop_table("attack_paths")

    op.drop_index("ix_findings_scan_severity", table_name="findings")
    op.drop_table("findings")

    op.drop_index("ix_graph_edges_scan_layer_risk", table_name="graph_edges")
    op.drop_table("graph_edges")

    op.drop_index("ix_graph_nodes_scan_node_type", table_name="graph_nodes")
    op.drop_table("graph_nodes")

    op.drop_index("ix_iac_artifacts_scan_file_path", table_name="iac_artifacts")
    op.drop_index("ix_iac_artifacts_scan_id", table_name="iac_artifacts")
    op.drop_table("iac_artifacts")

    op.drop_table("scans")
