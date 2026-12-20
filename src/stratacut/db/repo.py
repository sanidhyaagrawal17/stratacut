"""Repository layer for persisting and querying StrataCut scan records."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from stratacut.db.models import (
    AttackPath,
    Finding,
    GraphEdge,
    GraphNode,
    IaCArtifact,
    Scan,
    SynthesizedPatch,
    VerificationRun,
)


class ScanRepository:
    """SQLAlchemy 2.0 CRUD repository over the 8 normalized StrataCut tables."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_scan(
        self,
        *,
        name: str,
        status: str = "pending",
        scan_id: str | None = None,
        blast_radius_score: float = 0.0,
        reachable_crown_jewels: int = 0,
        total_attack_paths: int = 0,
        expected_flows_passed: int = 0,
        expected_flows_total: int = 0,
        commit: bool = True,
    ) -> Scan:
        kwargs: dict[str, Any] = {
            "name": name,
            "status": status,
            "blast_radius_score": blast_radius_score,
            "reachable_crown_jewels": reachable_crown_jewels,
            "total_attack_paths": total_attack_paths,
            "expected_flows_passed": expected_flows_passed,
            "expected_flows_total": expected_flows_total,
        }
        if scan_id is not None:
            kwargs["id"] = scan_id
        scan = Scan(**kwargs)
        self._session.add(scan)
        if commit:
            self._session.commit()
            self._session.refresh(scan)
        else:
            self._session.flush()
        return scan

    def get_scan(self, scan_id: str) -> Scan | None:
        stmt = select(Scan).where(Scan.id == scan_id)
        return self._session.scalars(stmt).first()

    def list_scans(self, *, limit: int = 100, offset: int = 0) -> list[Scan]:
        stmt = (
            select(Scan)
            .order_by(Scan.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def save_artifacts(
        self,
        scan_id: str,
        artifacts: Sequence[dict[str, Any]],
        *,
        commit: bool = True,
    ) -> list[IaCArtifact]:
        rows = [
            IaCArtifact(
                scan_id=scan_id,
                file_path=item["file_path"],
                artifact_type=item["artifact_type"],
                content=item["content"],
                sha256=item["sha256"],
            )
            for item in artifacts
        ]
        self._session.add_all(rows)
        if commit:
            self._session.commit()
        else:
            self._session.flush()
        return rows

    def save_graph(
        self,
        scan_id: str,
        *,
        nodes: Sequence[dict[str, Any]] = (),
        edges: Sequence[dict[str, Any]] = (),
        commit: bool = True,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        node_rows = [
            GraphNode(
                scan_id=scan_id,
                node_key=item["node_key"],
                node_type=item["node_type"],
                cloud=item["cloud"],
                is_entrypoint=bool(item.get("is_entrypoint", False)),
                is_crown_jewel=bool(item.get("is_crown_jewel", False)),
                attributes=dict(item.get("attributes") or {}),
            )
            for item in nodes
        ]
        edge_rows = [
            GraphEdge(
                scan_id=scan_id,
                source_key=item["source_key"],
                target_key=item["target_key"],
                edge_type=item["edge_type"],
                layer=item["layer"],
                risk=item["risk"],
                source_ref=item.get("source_ref", ""),
                attributes=dict(item.get("attributes") or {}),
            )
            for item in edges
        ]
        self._session.add_all(node_rows)
        self._session.add_all(edge_rows)
        if commit:
            self._session.commit()
        else:
            self._session.flush()
        return node_rows, edge_rows

    def save_findings(
        self,
        scan_id: str,
        findings: Sequence[dict[str, Any]],
        *,
        commit: bool = True,
    ) -> list[Finding]:
        rows = [
            Finding(
                scan_id=scan_id,
                rule_id=item["rule_id"],
                severity=item["severity"],
                layer=item["layer"],
                resource_ref=item["resource_ref"],
                title=item["title"],
                detail=item["detail"],
            )
            for item in findings
        ]
        self._session.add_all(rows)
        if commit:
            self._session.commit()
        else:
            self._session.flush()
        return rows

    def save_attack_paths(
        self,
        scan_id: str,
        attack_paths: Sequence[dict[str, Any]],
        *,
        commit: bool = True,
    ) -> list[AttackPath]:
        rows = [
            AttackPath(
                scan_id=scan_id,
                entrypoint_key=item["entrypoint_key"],
                crown_jewel_key=item["crown_jewel_key"],
                hop_count=int(item["hop_count"]),
                node_sequence=list(item.get("node_sequence") or []),
                edge_types=list(item.get("edge_types") or []),
                layers_crossed=list(item.get("layers_crossed") or []),
                risk_score=float(item.get("risk_score", 0.0)),
            )
            for item in attack_paths
        ]
        self._session.add_all(rows)
        if commit:
            self._session.commit()
        else:
            self._session.flush()
        return rows

    def save_patches(
        self,
        scan_id: str,
        patches: Sequence[dict[str, Any]],
        *,
        replace_existing: bool = False,
        commit: bool = True,
    ) -> list[SynthesizedPatch]:
        if replace_existing:
            self._session.execute(
                delete(SynthesizedPatch).where(SynthesizedPatch.scan_id == scan_id)
            )
        rows = [
            SynthesizedPatch(
                scan_id=scan_id,
                file_path=item["file_path"],
                patch_kind=item["patch_kind"],
                rationale=item["rationale"],
                unified_diff=item["unified_diff"],
                patched_content=item["patched_content"],
            )
            for item in patches
        ]
        self._session.add_all(rows)
        if commit:
            self._session.commit()
        else:
            self._session.flush()
        return rows

    def save_verification_run(
        self,
        scan_id: str,
        verification: dict[str, Any],
        *,
        commit: bool = True,
    ) -> VerificationRun:
        row = VerificationRun(
            scan_id=scan_id,
            before_attack_paths=int(verification["before_attack_paths"]),
            after_attack_paths=int(verification["after_attack_paths"]),
            before_blast_radius=float(verification["before_blast_radius"]),
            after_blast_radius=float(verification["after_blast_radius"]),
            expected_flows_preserved=bool(verification["expected_flows_preserved"]),
            expected_flows_passed=int(verification["expected_flows_passed"]),
            expected_flows_total=int(verification["expected_flows_total"]),
        )
        self._session.add(row)
        if commit:
            self._session.commit()
            self._session.refresh(row)
        else:
            self._session.flush()
        return row

    def delete_scan(self, scan_id: str) -> bool:
        stmt = delete(Scan).where(Scan.id == scan_id)
        result = self._session.execute(stmt)
        self._session.commit()
        return (result.rowcount or 0) > 0
