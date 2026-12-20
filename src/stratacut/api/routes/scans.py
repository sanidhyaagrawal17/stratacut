"""Scan, graph, findings, scenario, and patch-synthesis endpoints."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from stratacut.api.schemas import (
    AfterGraphPayload,
    AttackPathDTO,
    BlastRadiusMetricsDTO,
    FindingDTO,
    FindingsResponse,
    FlowCheckResultDTO,
    GraphEdgeDTO,
    GraphNodeDTO,
    GraphResponse,
    PatchEditDTO,
    ScanCreateRequest,
    ScanListItem,
    ScanSummaryResponse,
    ScenarioSummary,
    SynthesizeResponse,
)
from stratacut.db.models import AttackPath, Finding, GraphEdge, GraphNode, IaCArtifact
from stratacut.db.repo import ScanRepository
from stratacut.db.session import get_db
from stratacut.graph import build_graph
from stratacut.parsers import load_bundle_from_files
from stratacut.parsers.safety import safe_yaml_load
from stratacut.synthesizer import synthesize_patches
from stratacut.verifier import verify_bundle, verify_files

router = APIRouter(prefix="/api", tags=["scans"])

def _resolve_scenarios_dir() -> Path:
    candidates: list[Path] = []
    app_root = os.environ.get("STRATACUT_APP_ROOT", "").strip()
    if app_root:
        candidates.append(Path(app_root) / "benchmarks" / "scenarios")
    candidates.append(Path(__file__).resolve().parents[4] / "benchmarks" / "scenarios")
    candidates.append(Path.cwd() / "benchmarks" / "scenarios")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[-1]


SCENARIOS_DIR = _resolve_scenarios_dir()


def _infer_artifact_type(file_path: str, content: str) -> str:
    lower = file_path.lower()
    if lower.endswith(".tf"):
        if 'provider "google"' in content or "google_" in content:
            return "gcp_tf"
        return "aws_tf"
    if "expected_flows" in lower or "expected_flows:" in content:
        return "policy_spec"
    return "k8s_yaml"


def _sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _metrics_dto(metrics: Any) -> BlastRadiusMetricsDTO:
    return BlastRadiusMetricsDTO(
        reachable_crown_jewels=metrics.reachable_crown_jewels,
        total_crown_jewels=metrics.total_crown_jewels,
        reachable_privileged_identities=metrics.reachable_privileged_identities,
        total_attack_paths=metrics.total_attack_paths,
        min_hop_count=metrics.min_hop_count,
        mean_hop_count=metrics.mean_hop_count,
        blast_radius_score=metrics.blast_radius_score,
    )


def _extract_graph_payload(
    graph: Any,
    entrypoints: set[str],
    crown_jewels: set[str],
    attack_paths: list[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[AttackPathDTO]]:
    nodes: list[dict[str, Any]] = []
    for node_id, data in graph.nodes(data=True):
        attrs = dict(data)
        node_type = str(attrs.pop("node_type", attrs.pop("type", "resource")))
        cloud = str(attrs.pop("cloud", "unknown"))
        nodes.append(
            {
                "node_key": str(node_id),
                "node_type": node_type,
                "cloud": cloud,
                "is_entrypoint": str(node_id) in entrypoints,
                "is_crown_jewel": str(node_id) in crown_jewels,
                "attributes": attrs,
            }
        )

    edges: list[dict[str, Any]] = []
    for src, dst, data in graph.edges(data=True):
        attrs = dict(data)
        edge_type = str(attrs.pop("edge_type", attrs.pop("kind", "CONNECTS")))
        layer = str(attrs.pop("layer", "unknown"))
        risk = str(attrs.pop("risk", "none"))
        source_ref = str(attrs.pop("source_ref", ""))
        edges.append(
            {
                "source_key": str(src),
                "target_key": str(dst),
                "edge_type": edge_type,
                "layer": layer,
                "risk": risk,
                "source_ref": source_ref,
                "attributes": attrs,
            }
        )

    path_dtos = [
        AttackPathDTO(
            entrypoint=p.entrypoint,
            crown_jewel=p.crown_jewel,
            nodes=list(p.nodes),
            edge_types=list(p.edge_types),
            layers_crossed=list(p.layers_crossed),
            hop_count=p.hop_count,
            risk_score=p.risk_score,
        )
        for p in attack_paths
    ]
    return nodes, edges, path_dtos


def _extract_node_ids(items: Any) -> set[str]:
    result: set[str] = set()
    for item in items or ():
        if isinstance(item, str):
            result.add(item)
        elif hasattr(item, "node_id"):
            result.add(str(item.node_id))
    return result


_SCENARIO_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _run_and_persist_scan(
    db: Session,
    *,
    name: str,
    files: dict[str, str],
) -> ScanSummaryResponse:
    try:
        bundle = load_bundle_from_files(files)
    except (yaml.YAMLError, ValueError, Exception) as exc:
        if isinstance(exc, (yaml.YAMLError, ValueError)) or "hcl" in exc.__class__.__module__.lower() or "lark" in exc.__class__.__module__.lower():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid IaC input: {exc.__class__.__name__}",
            ) from exc
        raise
    graph = build_graph(bundle)
    report = verify_bundle(bundle)

    entrypoints = _extract_node_ids(getattr(bundle.policy_spec, "entrypoints", ()))
    crown_jewels = _extract_node_ids(getattr(bundle.policy_spec, "crown_jewels", ()))
    if not entrypoints:
        entrypoints = {n for n in ("external:internet", "external:public_users") if n in graph}

    expected_total = len(report.flow_results)
    expected_passed = sum(1 for f in report.flow_results if f.passed)

    repo = ScanRepository(db)
    try:
        scan = repo.create_scan(
            name=name,
            status="completed",
            blast_radius_score=report.metrics.blast_radius_score,
            reachable_crown_jewels=report.metrics.reachable_crown_jewels,
            total_attack_paths=report.metrics.total_attack_paths,
            expected_flows_passed=expected_passed,
            expected_flows_total=expected_total,
            commit=False,
        )

        repo.save_artifacts(
            scan.id,
            [
                {
                    "file_path": fp,
                    "artifact_type": _infer_artifact_type(fp, content),
                    "content": content,
                    "sha256": _sha256(content),
                }
                for fp, content in files.items()
            ],
            commit=False,
        )

        node_rows, edge_rows, _ = _extract_graph_payload(
            graph, entrypoints, crown_jewels, report.attack_paths
        )
        repo.save_graph(scan.id, nodes=node_rows, edges=edge_rows, commit=False)

        repo.save_findings(
            scan.id,
            [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "layer": f.layer,
                    "resource_ref": f.resource_ref,
                    "title": f.title,
                    "detail": f.detail,
                }
                for f in report.findings
            ],
            commit=False,
        )

        repo.save_attack_paths(
            scan.id,
            [
                {
                    "entrypoint_key": p.entrypoint,
                    "crown_jewel_key": p.crown_jewel,
                    "hop_count": max(p.hop_count, 1),
                    "node_sequence": list(p.nodes),
                    "edge_types": list(p.edge_types),
                    "layers_crossed": list(p.layers_crossed),
                    "risk_score": p.risk_score,
                }
                for p in report.attack_paths
            ],
            commit=False,
        )
        db.commit()
        db.refresh(scan)
    except Exception:
        db.rollback()
        raise

    return ScanSummaryResponse(
        scan_id=scan.id,
        name=scan.name,
        status=scan.status,
        metrics=_metrics_dto(report.metrics),
        all_expected_flows_passed=report.all_expected_flows_passed,
        finding_count=len(report.findings),
        attack_path_count=len(report.attack_paths),
        created_at=scan.created_at,
    )


def _load_scenario_files(scenario_dir: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(scenario_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.name == "metadata.yaml":
            continue
        if path.suffix.lower() in {".tf", ".yaml", ".yml"}:
            rel = path.relative_to(scenario_dir).as_posix()
            files[rel] = path.read_text(encoding="utf-8")
    return files


@router.get("/scenarios", response_model=list[ScenarioSummary])
def list_scenarios() -> list[ScenarioSummary]:
    if not SCENARIOS_DIR.exists():
        return []
    items: list[ScenarioSummary] = []
    for meta_path in sorted(SCENARIOS_DIR.glob("*/metadata.yaml")):
        raw = safe_yaml_load(meta_path.read_text(encoding="utf-8"), label=str(meta_path.name)) or {}
        scenario_id = str(raw.get("id") or meta_path.parent.name)
        items.append(
            ScenarioSummary(
                id=scenario_id,
                category=str(raw.get("category") or "general"),
                title=str(raw.get("title") or scenario_id),
                expected_vulnerable=bool(raw.get("expected_vulnerable", True)),
                description=str(raw.get("description") or ""),
            )
        )
    return items


@router.post("/scans", response_model=ScanSummaryResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreateRequest,
    db: Session = Depends(get_db),
) -> ScanSummaryResponse:
    return _run_and_persist_scan(db, name=payload.name, files=payload.files)


@router.post(
    "/scans/scenario/{scenario_id}",
    response_model=ScanSummaryResponse,
    status_code=status.HTTP_201_CREATED,
)
def scan_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
) -> ScanSummaryResponse:
    if not _SCENARIO_ID_RE.fullmatch(scenario_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scenario not found",
        )
    scenarios_root = SCENARIOS_DIR.resolve()
    scenario_dir = (SCENARIOS_DIR / scenario_id).resolve()
    if not scenario_dir.is_relative_to(scenarios_root) or not scenario_dir.is_dir():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scenario not found",
        )
    files = _load_scenario_files(scenario_dir)
    if not files:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scenario not found",
        )
    return _run_and_persist_scan(db, name=scenario_id, files=files)


@router.get("/scans", response_model=list[ScanListItem])
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[ScanListItem]:
    repo = ScanRepository(db)
    scans = repo.list_scans(limit=limit, offset=offset)
    return [
        ScanListItem(
            scan_id=s.id,
            name=s.name,
            status=s.status,
            blast_radius_score=s.blast_radius_score,
            reachable_crown_jewels=s.reachable_crown_jewels,
            total_attack_paths=s.total_attack_paths,
            expected_flows_passed=s.expected_flows_passed,
            expected_flows_total=s.expected_flows_total,
            created_at=s.created_at,
        )
        for s in scans
    ]


@router.get("/scans/{scan_id}/graph", response_model=GraphResponse)
def get_scan_graph(
    scan_id: str,
    db: Session = Depends(get_db),
) -> GraphResponse:
    repo = ScanRepository(db)
    if repo.get_scan(scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    nodes = list(db.scalars(select(GraphNode).where(GraphNode.scan_id == scan_id)).all())
    edges = list(db.scalars(select(GraphEdge).where(GraphEdge.scan_id == scan_id)).all())
    paths = list(db.scalars(select(AttackPath).where(AttackPath.scan_id == scan_id)).all())

    return GraphResponse(
        scan_id=scan_id,
        nodes=[
            GraphNodeDTO(
                id=n.node_key,
                node_type=n.node_type,
                cloud=n.cloud,
                is_entrypoint=n.is_entrypoint,
                is_crown_jewel=n.is_crown_jewel,
                attributes=n.attributes or {},
            )
            for n in nodes
        ],
        edges=[
            GraphEdgeDTO(
                source=e.source_key,
                target=e.target_key,
                edge_type=e.edge_type,
                layer=e.layer,
                risk=e.risk,
                source_ref=e.source_ref,
                attributes=e.attributes or {},
            )
            for e in edges
        ],
        attack_paths=[
            AttackPathDTO(
                entrypoint=p.entrypoint_key,
                crown_jewel=p.crown_jewel_key,
                nodes=list(p.node_sequence or []),
                edge_types=list(p.edge_types or []),
                layers_crossed=list(p.layers_crossed or []),
                hop_count=p.hop_count,
                risk_score=p.risk_score,
            )
            for p in paths
        ],
    )


@router.get("/scans/{scan_id}/findings", response_model=FindingsResponse)
def get_scan_findings(
    scan_id: str,
    db: Session = Depends(get_db),
) -> FindingsResponse:
    repo = ScanRepository(db)
    scan = repo.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    finding_rows = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all())
    artifact_rows = list(
        db.scalars(select(IaCArtifact).where(IaCArtifact.scan_id == scan_id)).all()
    )
    files = {a.file_path: a.content for a in artifact_rows}

    if files:
        report = verify_files(files)
        metrics_dto = _metrics_dto(report.metrics)
        flow_dtos = [
            FlowCheckResultDTO(
                flow_id=f.flow_id,
                flow_type=f.flow_type,
                source=f.source,
                target=f.target,
                passed=f.passed,
                reason=f.reason,
                matched_path=list(f.matched_path),
            )
            for f in report.flow_results
        ]
    else:
        metrics_dto = BlastRadiusMetricsDTO(
            reachable_crown_jewels=scan.reachable_crown_jewels,
            total_crown_jewels=0,
            reachable_privileged_identities=0,
            total_attack_paths=scan.total_attack_paths,
            min_hop_count=None,
            mean_hop_count=None,
            blast_radius_score=scan.blast_radius_score,
        )
        flow_dtos = []

    return FindingsResponse(
        scan_id=scan_id,
        metrics=metrics_dto,
        findings=[
            FindingDTO(
                rule_id=f.rule_id,
                severity=f.severity,
                layer=f.layer,
                resource_ref=f.resource_ref,
                title=f.title,
                detail=f.detail,
            )
            for f in finding_rows
        ],
        flow_results=flow_dtos,
    )


@router.post("/scans/{scan_id}/synthesize", response_model=SynthesizeResponse)
def synthesize_scan_patches(
    scan_id: str,
    db: Session = Depends(get_db),
) -> SynthesizeResponse:
    repo = ScanRepository(db)
    scan = repo.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    artifact_rows = list(
        db.scalars(select(IaCArtifact).where(IaCArtifact.scan_id == scan_id)).all()
    )
    if not artifact_rows:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scan has no stored IaC artifacts",
        )

    files = {a.file_path: a.content for a in artifact_rows}
    result = synthesize_patches(files)

    after_flows = result.after_report.flow_results
    after_passed = sum(1 for f in after_flows if f.passed)
    try:
        repo.save_patches(
            scan_id,
            [
                {
                    "file_path": p.file_path,
                    "patch_kind": p.patch_kind,
                    "rationale": p.rationale,
                    "unified_diff": p.unified_diff,
                    "patched_content": p.patched_content,
                }
                for p in result.accepted_patches
            ],
            replace_existing=True,
            commit=False,
        )
        repo.save_verification_run(
            scan_id,
            {
                "before_attack_paths": result.before_report.metrics.total_attack_paths,
                "after_attack_paths": result.after_report.metrics.total_attack_paths,
                "before_blast_radius": result.before_report.metrics.blast_radius_score,
                "after_blast_radius": result.after_report.metrics.blast_radius_score,
                "expected_flows_preserved": result.zero_regression_verified,
                "expected_flows_passed": after_passed,
                "expected_flows_total": len(after_flows),
            },
            commit=False,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    after_bundle = load_bundle_from_files(result.patched_files)
    after_nx = build_graph(after_bundle)
    entrypoints = _extract_node_ids(getattr(after_bundle.policy_spec, "entrypoints", ()))
    crown_jewels = _extract_node_ids(getattr(after_bundle.policy_spec, "crown_jewels", ()))
    if not entrypoints:
        entrypoints = {n for n in ("external:internet", "external:public_users") if n in after_nx}
    after_nodes, after_edges, after_paths = _extract_graph_payload(
        after_nx, entrypoints, crown_jewels, result.after_report.attack_paths
    )

    return SynthesizeResponse(
        scan_id=scan_id,
        accepted_patches=[
            PatchEditDTO(
                file_path=p.file_path,
                patch_kind=p.patch_kind,
                rationale=p.rationale,
                unified_diff=p.unified_diff,
            )
            for p in result.accepted_patches
        ],
        rejected_candidates=list(result.rejected_candidates),
        before_metrics=_metrics_dto(result.before_report.metrics),
        after_metrics=_metrics_dto(result.after_report.metrics),
        blast_radius_delta=result.blast_radius_delta,
        attack_paths_eliminated=result.attack_paths_eliminated,
        zero_regression_verified=result.zero_regression_verified,
        after_graph=AfterGraphPayload(
            nodes=[
                GraphNodeDTO(
                    id=n["node_key"],
                    node_type=n["node_type"],
                    cloud=n["cloud"],
                    is_entrypoint=n["is_entrypoint"],
                    is_crown_jewel=n["is_crown_jewel"],
                    attributes=n["attributes"],
                )
                for n in after_nodes
            ],
            edges=[
                GraphEdgeDTO(
                    source=e["source_key"],
                    target=e["target_key"],
                    edge_type=e["edge_type"],
                    layer=e["layer"],
                    risk=e["risk"],
                    source_ref=e["source_ref"],
                    attributes=e["attributes"],
                )
                for e in after_edges
            ],
            attack_paths=after_paths,
        ),
    )
