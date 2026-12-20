"""Tests for StrataCut SQLAlchemy 2.0 schema, repository CRUD, and Alembic migrations."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from stratacut.db import (
    AttackPath,
    Finding,
    GraphEdge,
    GraphNode,
    IaCArtifact,
    Scan,
    ScanRepository,
    SynthesizedPatch,
    VerificationRun,
    create_db_engine,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TABLES = {
    "scans",
    "iac_artifacts",
    "graph_nodes",
    "graph_edges",
    "findings",
    "attack_paths",
    "synthesized_patches",
    "verification_runs",
}


def _make_alembic_config(db_url: str, output_buffer: io.StringIO | None = None) -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"), output_buffer=output_buffer)
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_alembic_upgrade_downgrade_upgrade_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "migration_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)

    cfg = _make_alembic_config(db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES.issubset(tables)
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")
    engine = create_db_engine(db_url)
    try:
        tables_after_down = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES.isdisjoint(tables_after_down)
    finally:
        engine.dispose()

    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        tables_after_reup = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES.issubset(tables_after_reup)
    finally:
        engine.dispose()


def test_alembic_postgresql_offline_ddl(monkeypatch: pytest.MonkeyPatch) -> None:
    pg_url = "postgresql+psycopg://stratacut:stratacut@localhost:5432/stratacut"
    monkeypatch.setenv("DATABASE_URL", pg_url)

    buf = io.StringIO()
    cfg = _make_alembic_config(pg_url, output_buffer=buf)
    command.upgrade(cfg, "head", sql=True)

    ddl = buf.getvalue()
    assert ddl.strip()
    for table in EXPECTED_TABLES:
        assert f"CREATE TABLE {table}" in ddl
    assert "ON DELETE CASCADE" in ddl
    assert "ck_scans_status" in ddl
    assert "ck_findings_severity" in ddl
    assert "ck_attack_paths_hop_count" in ddl
    assert "uq_graph_nodes_scan_node_key" in ddl
    assert "JSON" in ddl


def _create_migrated_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Session, object]:
    db_file = tmp_path / "crud_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    command.upgrade(_make_alembic_config(db_url), "head")

    engine = create_db_engine(db_url)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    return session_factory(), engine


def test_repository_full_crud_and_cascade_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session, engine = _create_migrated_session(tmp_path, monkeypatch)
    try:
        repo = ScanRepository(session)
        scan = repo.create_scan(
            name="aws-k8s-prod",
            status="completed",
            blast_radius_score=7.5,
            reachable_crown_jewels=2,
            total_attack_paths=3,
            expected_flows_passed=4,
            expected_flows_total=4,
        )

        fetched = repo.get_scan(scan.id)
        assert fetched is not None
        assert fetched.name == "aws-k8s-prod"
        assert fetched.status == "completed"
        assert len(repo.list_scans()) == 1

        content = 'resource "aws_s3_bucket" "data" {}'
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        artifacts = repo.save_artifacts(
            scan.id,
            [
                {
                    "file_path": "terraform/aws/main.tf",
                    "artifact_type": "aws_tf",
                    "content": content,
                    "sha256": digest,
                }
            ],
        )
        assert len(artifacts) == 1

        nodes, edges = repo.save_graph(
            scan.id,
            nodes=[
                {
                    "node_key": "k8s:ingress/web",
                    "node_type": "ingress",
                    "cloud": "aws",
                    "is_entrypoint": True,
                    "is_crown_jewel": False,
                    "attributes": {"public": True},
                },
                {
                    "node_key": "aws:s3/prod-secrets",
                    "node_type": "s3_bucket",
                    "cloud": "aws",
                    "is_entrypoint": False,
                    "is_crown_jewel": True,
                    "attributes": {"encryption": "aws:kms"},
                },
            ],
            edges=[
                {
                    "source_key": "k8s:ingress/web",
                    "target_key": "aws:s3/prod-secrets",
                    "edge_type": "CAN_ACCESS",
                    "layer": "iam",
                    "risk": "high",
                    "source_ref": "terraform/aws/main.tf:1",
                    "attributes": {"wildcard": True},
                }
            ],
        )
        assert len(nodes) == 2
        assert len(edges) == 1

        findings = repo.save_findings(
            scan.id,
            [
                {
                    "rule_id": "IAM-001",
                    "severity": "critical",
                    "layer": "iam",
                    "resource_ref": "aws:s3/prod-secrets",
                    "title": "Wildcard IAM grant",
                    "detail": "Role grants s3:* on *.",
                }
            ],
        )
        assert len(findings) == 1

        paths = repo.save_attack_paths(
            scan.id,
            [
                {
                    "entrypoint_key": "k8s:ingress/web",
                    "crown_jewel_key": "aws:s3/prod-secrets",
                    "hop_count": 2,
                    "node_sequence": ["k8s:ingress/web", "aws:s3/prod-secrets"],
                    "edge_types": ["CAN_ACCESS"],
                    "layers_crossed": ["k8s", "iam"],
                    "risk_score": 9.2,
                }
            ],
        )
        assert len(paths) == 1

        patches = repo.save_patches(
            scan.id,
            [
                {
                    "file_path": "terraform/aws/main.tf",
                    "patch_kind": "least_privilege_iam",
                    "rationale": "Scope IAM action to s3:GetObject on target bucket.",
                    "unified_diff": "--- a/main.tf\n+++ b/main.tf\n",
                    "patched_content": content,
                }
            ],
        )
        assert len(patches) == 1

        verification = repo.save_verification_run(
            scan.id,
            {
                "before_attack_paths": 3,
                "after_attack_paths": 0,
                "before_blast_radius": 7.5,
                "after_blast_radius": 0.0,
                "expected_flows_preserved": True,
                "expected_flows_passed": 4,
                "expected_flows_total": 4,
            },
        )
        assert verification.expected_flows_preserved is True

        assert repo.delete_scan(scan.id) is True
        assert repo.get_scan(scan.id) is None

        # Verify ON DELETE CASCADE purged all child rows across all 7 child tables
        for model in (
            IaCArtifact,
            GraphNode,
            GraphEdge,
            Finding,
            AttackPath,
            SynthesizedPatch,
            VerificationRun,
        ):
            remaining = session.scalars(
                select(model).where(model.scan_id == scan.id)
            ).all()
            assert remaining == [], f"Expected cascade delete for {model.__tablename__}"
    finally:
        session.close()
        engine.dispose()


def test_constraints_reject_invalid_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session, engine = _create_migrated_session(tmp_path, monkeypatch)
    try:
        repo = ScanRepository(session)

        # Invalid Scan.status CheckConstraint
        with pytest.raises(IntegrityError):
            repo.create_scan(name="bad-status", status="unknown")
        session.rollback()

        valid_scan = repo.create_scan(name="valid", status="pending")

        # Invalid Finding.severity CheckConstraint
        with pytest.raises(IntegrityError):
            repo.save_findings(
                valid_scan.id,
                [
                    {
                        "rule_id": "R1",
                        "severity": "extreme",
                        "layer": "iam",
                        "resource_ref": "res",
                        "title": "t",
                        "detail": "d",
                    }
                ],
            )
        session.rollback()

        # Invalid AttackPath.hop_count CheckConstraint
        with pytest.raises(IntegrityError):
            repo.save_attack_paths(
                valid_scan.id,
                [
                    {
                        "entrypoint_key": "a",
                        "crown_jewel_key": "b",
                        "hop_count": 0,
                    }
                ],
            )
        session.rollback()

        # Duplicate (scan_id, node_key) UniqueConstraint
        repo.save_graph(
            valid_scan.id,
            nodes=[
                {
                    "node_key": "dup:node",
                    "node_type": "pod",
                    "cloud": "k8s",
                }
            ],
        )
        with pytest.raises(IntegrityError):
            repo.save_graph(
                valid_scan.id,
                nodes=[
                    {
                        "node_key": "dup:node",
                        "node_type": "pod",
                        "cloud": "k8s",
                    }
                ],
            )
        session.rollback()
    finally:
        session.close()
        engine.dispose()
