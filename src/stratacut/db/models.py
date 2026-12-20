"""Normalized 3NF SQLAlchemy 2.0 schema for StrataCut (8 tables).

Compatible with both PostgreSQL (production) and SQLite (local/tests).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from stratacut.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_uuid() -> str:
    return str(uuid4())


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','completed','failed')",
            name="ck_scans_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    blast_radius_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reachable_crown_jewels: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_attack_paths: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expected_flows_passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expected_flows_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    artifacts: Mapped[list[IaCArtifact]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    nodes: Mapped[list[GraphNode]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    edges: Mapped[list[GraphEdge]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    attack_paths: Mapped[list[AttackPath]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    patches: Mapped[list[SynthesizedPatch]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    verification_runs: Mapped[list[VerificationRun]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class IaCArtifact(Base):
    __tablename__ = "iac_artifacts"
    __table_args__ = (
        Index("ix_iac_artifacts_scan_id", "scan_id"),
        Index("ix_iac_artifacts_scan_file_path", "scan_id", "file_path"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="artifacts")


class GraphNode(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (
        UniqueConstraint("scan_id", "node_key", name="uq_graph_nodes_scan_node_key"),
        Index("ix_graph_nodes_scan_node_type", "scan_id", "node_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    node_key: Mapped[str] = mapped_column(String(512), nullable=False)
    node_type: Mapped[str] = mapped_column(String(128), nullable=False)
    cloud: Mapped[str] = mapped_column(String(64), nullable=False)
    is_entrypoint: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="nodes")


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (
        Index("ix_graph_edges_scan_layer_risk", "scan_id", "layer", "risk"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    source_key: Mapped[str] = mapped_column(String(512), nullable=False)
    target_key: Mapped[str] = mapped_column(String(512), nullable=False)
    edge_type: Mapped[str] = mapped_column(String(128), nullable=False)
    layer: Mapped[str] = mapped_column(String(64), nullable=False)
    risk: Mapped[str] = mapped_column(String(32), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="edges")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical','high','medium','low','info')",
            name="ck_findings_severity",
        ),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    layer: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="findings")


class AttackPath(Base):
    __tablename__ = "attack_paths"
    __table_args__ = (
        CheckConstraint("hop_count >= 1", name="ck_attack_paths_hop_count"),
        Index("ix_attack_paths_scan_hop_count", "scan_id", "hop_count"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    entrypoint_key: Mapped[str] = mapped_column(String(512), nullable=False)
    crown_jewel_key: Mapped[str] = mapped_column(String(512), nullable=False)
    hop_count: Mapped[int] = mapped_column(Integer, nullable=False)
    node_sequence: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    edge_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    layers_crossed: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    scan: Mapped[Scan] = relationship(back_populates="attack_paths")


class SynthesizedPatch(Base):
    __tablename__ = "synthesized_patches"
    __table_args__ = (
        Index("ix_synthesized_patches_scan_file_path", "scan_id", "file_path"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    patch_kind: Mapped[str] = mapped_column(String(128), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    unified_diff: Mapped[str] = mapped_column(Text, nullable=False)
    patched_content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="patches")


class VerificationRun(Base):
    __tablename__ = "verification_runs"
    __table_args__ = (
        Index("ix_verification_runs_scan_verified_at", "scan_id", "verified_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    before_attack_paths: Mapped[int] = mapped_column(Integer, nullable=False)
    after_attack_paths: Mapped[int] = mapped_column(Integer, nullable=False)
    before_blast_radius: Mapped[float] = mapped_column(Float, nullable=False)
    after_blast_radius: Mapped[float] = mapped_column(Float, nullable=False)
    expected_flows_preserved: Mapped[bool] = mapped_column(Boolean, nullable=False)
    expected_flows_passed: Mapped[int] = mapped_column(Integer, nullable=False)
    expected_flows_total: Mapped[int] = mapped_column(Integer, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    scan: Mapped[Scan] = relationship(back_populates="verification_runs")
