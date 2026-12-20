"""Pydantic v2 models for StrataCut verification reports."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Finding(BaseModel):
    """Single security finding surfaced by the graph verifier or baseline linter."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    layer: str
    resource_ref: str
    title: str
    detail: str
    source_node: str = ""
    target_node: str = ""


class AttackPath(BaseModel):
    """Multi-hop lateral-movement path from an untrusted entrypoint to a crown jewel."""

    model_config = ConfigDict(extra="forbid")

    entrypoint: str
    crown_jewel: str
    nodes: list[str]
    edge_types: list[str]
    layers_crossed: list[str]
    hop_count: int
    risk_score: float
    source_refs: list[str] = Field(default_factory=list)


class FlowCheckResult(BaseModel):
    """Result of verifying a single declared legitimate ExpectedFlow."""

    model_config = ConfigDict(extra="forbid")

    flow_id: str
    flow_type: str
    source: str
    target: str
    passed: bool
    reason: str
    matched_path: list[str] = Field(default_factory=list)


class BlastRadiusMetrics(BaseModel):
    """Quantitative blast-radius summary for a verified IaC graph."""

    model_config = ConfigDict(extra="forbid")

    reachable_crown_jewels: int
    total_crown_jewels: int
    reachable_privileged_identities: int
    total_attack_paths: int
    min_hop_count: int | None
    mean_hop_count: float | None
    blast_radius_score: float


class VerificationReport(BaseModel):
    """Complete output of verifying an IaC bundle against its PolicySpec."""

    model_config = ConfigDict(extra="forbid")

    findings: list[Finding]
    attack_paths: list[AttackPath]
    flow_results: list[FlowCheckResult]
    metrics: BlastRadiusMetrics
    all_expected_flows_passed: bool
    graph_node_count: int
    graph_edge_count: int
